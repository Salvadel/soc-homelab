#!/usr/bin/env python3
"""
enum_users_shares.py

Discovery investigation script for the Wazuh Investigations homelab series.
Performs anonymous (null session) SAMR RID cycling to enumerate local
accounts, plus SRVSVC share enumeration and per-share access attempts,
against a Windows target. Every lookup and every share access opens a
fresh anonymous SMB session on purpose, so each action produces its own
authentication event in Windows Security logs rather than hiding behind
one long-lived connection, for detection engineering practice in Wazuh.

MITRE ATT&CK:
    T1087.001  Account Discovery: Local Account
    T1135      Network Share Discovery

Environment:
    Kali (attacker):      192.168.30.30
    Windows 11 (target):  192.168.20.20

For lab use only. Only run this against systems you own and control.
"""

import argparse
import csv
import random
import time
from datetime import datetime

from impacket.smbconnection import SMBConnection
from impacket.dcerpc.v5 import transport, samr, srvsvc
from impacket.dcerpc.v5.dtypes import MAXIMUM_ALLOWED


def get_dce_rpc(target, pipe):
    """Open a brand new anonymous SMB session and bind to the given named pipe."""
    conn = SMBConnection(target, target)
    conn.login('', '')
    rpctransport = transport.SMBTransport(target, filename=pipe)
    rpctransport.set_smb_connection(conn)
    dce = rpctransport.get_dce_rpc()
    dce.connect()
    return dce


def get_domain_handle(dce):
    """Bind SAMR, open the local SAM server, and open the machine's local domain."""
    dce.bind(samr.MSRPC_UUID_SAMR)
    server_handle = samr.hSamrConnect2(dce)['ServerHandle']

    resp = samr.hSamrEnumerateDomainsInSamServer(dce, server_handle)
    domains = [d['Name'] for d in resp['Buffer']['Buffer']]

    # Skip the "Builtin" pseudo domain, use the machine's own local domain
    domain_name = next((d for d in domains if d.lower() != 'builtin'), domains[0])

    sid_resp = samr.hSamrLookupDomainInSamServer(dce, server_handle, domain_name)
    domain_sid = sid_resp['DomainId']

    domain_handle = samr.hSamrOpenDomain(
        dce, server_handle, MAXIMUM_ALLOWED, domain_sid
    )['DomainHandle']

    return domain_handle


def lookup_rid(target, rid):
    """Open a brand new anonymous session and resolve a single RID to a name."""
    dce = None
    try:
        dce = get_dce_rpc(target, r'\samr')
        domain_handle = get_domain_handle(dce)
        resp = samr.hSamrLookupIdsInDomain(dce, domain_handle, [rid])
        name = resp['Names']['Names'][0]['Data']
        dce.disconnect()
        return True, name
    except Exception as e:
        if dce is not None:
            try:
                dce.disconnect()
            except Exception:
                pass
        return False, str(e)


def enum_shares(target):
    """Open a fresh anonymous session and enumerate shares via SRVSVC."""
    dce = get_dce_rpc(target, r'\srvsvc')
    dce.bind(srvsvc.MSRPC_UUID_SRVSVC)
    resp = srvsvc.hNetrShareEnum(dce, 1)
    shares = [s['shi1_netname'][:-1] for s in resp['InfoStruct']['ShareInfo']['Level1']['Buffer']]
    dce.disconnect()
    return shares


def try_share_access(target, share_name):
    """Open a fresh anonymous session and attempt to connect to a single share."""
    try:
        conn = SMBConnection(target, target)
        conn.login('', '')
        tid = conn.connectTree(share_name)
        conn.disconnectTree(tid)
        conn.close()
        return True
    except Exception:
        return False


def main():
    parser = argparse.ArgumentParser(
        description="Anonymous account and share enumeration for the Wazuh Investigations lab"
    )
    parser.add_argument("--target", default="192.168.20.20",
                         help="Windows target IP, default 192.168.20.20")
    parser.add_argument("--rid-start", type=int, default=500,
                         help="First RID to enumerate, default 500")
    parser.add_argument("--rid-end", type=int, default=1100,
                         help="Last RID to enumerate, default 1100")
    parser.add_argument("--min-delay", type=float, default=0.2,
                         help="Minimum delay between actions in seconds")
    parser.add_argument("--max-delay", type=float, default=0.8,
                         help="Maximum delay between actions in seconds")
    parser.add_argument("--log-file", default="enum_log.csv",
                         help="CSV file to write the enumeration log to")
    args = parser.parse_args()

    print(f"Target: {args.target}")
    print(f"RID range: {args.rid_start} to {args.rid_end}")
    print("Starting anonymous SAMR RID cycling, one fresh session per RID.\n")

    with open(args.log_file, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["timestamp", "action", "target_value", "result", "details"])

        # Account discovery via RID cycling, one fresh anonymous session per RID
        for rid in range(args.rid_start, args.rid_end + 1):
            timestamp = datetime.now().isoformat()
            found, detail = lookup_rid(args.target, rid)
            result = "FOUND" if found else "NOT_FOUND"
            writer.writerow([timestamp, "rid_lookup", rid, result, detail])
            f.flush()
            print(f"[RID {rid}] {result} -> {detail}")
            time.sleep(random.uniform(args.min_delay, args.max_delay))

        # Share discovery
        print("\nEnumerating shares...")
        timestamp = datetime.now().isoformat()
        try:
            shares = enum_shares(args.target)
            writer.writerow([timestamp, "share_enum", "-", "SUCCESS", ";".join(shares)])
            print(f"Discovered shares: {shares}")
        except Exception as e:
            shares = []
            writer.writerow([timestamp, "share_enum", "-", "FAILURE", str(e)])
            print(f"Share enumeration failed: {e}")

        # Per-share access attempts, one fresh anonymous session each
        for share in shares:
            timestamp = datetime.now().isoformat()
            accessible = try_share_access(args.target, share)
            result = "ACCESSIBLE" if accessible else "DENIED"
            writer.writerow([timestamp, "share_access", share, result, ""])
            print(f"[SHARE {share}] {result}")
            time.sleep(random.uniform(args.min_delay, args.max_delay))

    print(f"\nDone. Results logged to {args.log_file}")


if __name__ == "__main__":
    main()
