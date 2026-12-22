#!/usr/bin/env python3
"""Privileged administrative update of the NDP guard's protected addresses.

replace OLD NEW: atomically update active binding and retire OLD (drop all NAs
for OLD in enforce mode). release OLD: clear a retired target for reuse.

This modifies *switch policy only*; address reconfiguration on the server and
its clients is an independently coordinated administrative operation.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import sys
import tempfile

import ndp_guard as guard


def normalize_address(text):
    address = ipaddress.IPv6Address(text)
    if address.is_multicast or address.is_unspecified:
        raise ValueError("An endpoint address must be unicast and specified")
    return str(address)


def make_updated_policy(policy, action, old, new=None):
    # Validate the original document before editing it.
    guard.parse_policy(policy)
    result = json.loads(json.dumps(policy))
    result.setdefault("retired_targets", [])
    old = normalize_address(old)
    retired = [normalize_address(a) for a in result["retired_targets"]]

    if action == "release":
        if old not in retired:
            raise ValueError(f"Address is not retired: {old}")
        result["retired_targets"] = [a for a in retired if a != old]
    elif action == "replace":
        new = normalize_address(new)
        if new == old:
            raise ValueError("Old and new addresses are identical")
        if new in retired:
            raise ValueError(f"New address is retired; release it explicitly first: {new}")
        indices = [i for i, entry in enumerate(result["bindings"])
                   if normalize_address(entry["target_ipv6"]) == old]
        if len(indices) != 1:
            raise ValueError(f"Old address must be an active protected binding: {old}")
        if any(normalize_address(entry["target_ipv6"]) == new for entry in result["bindings"]):
            raise ValueError(f"New address already has a binding: {new}")
        result["bindings"][indices[0]]["target_ipv6"] = new
        result["retired_targets"].append(old)
    else:
        raise ValueError(f"Unsupported action: {action}")

    guard.parse_policy(result)
    return result


def write_and_apply(original, updated, path):
    """Prepare policy on disk, apply a single nft transaction, then commit file.

    A failed rule validation/apply keeps the original policy file unchanged.
    If the final atomic file rename fails, attempt to restore old nft rules.
    """
    path = Path(path)
    tmp_name = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", dir=path.parent,
                                         prefix=".ndp-policy-", delete=False) as f:
            tmp_name = f.name
            os.fchmod(f.fileno(), path.stat().st_mode & 0o777)
            json.dump(updated, f, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())

        # Includes nft -c validation and atomic nft transaction.
        guard.apply_policy(updated, "enforce")
        try:
            os.replace(tmp_name, path)
            tmp_name = None
        except OSError as exc:
            try:
                guard.apply_policy(original, "enforce")
            except Exception as rollback_exc:
                raise RuntimeError(
                    f"Policy commit failed ({exc}); FIREWALL ROLLBACK FAILED: {rollback_exc}"
                ) from exc
            raise
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except FileNotFoundError:
                pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="action", required=True)
    replace = subparsers.add_parser("replace", help="replace a protected IPv6 address; retire the old one")
    replace.add_argument("old_ipv6")
    replace.add_argument("new_ipv6")
    release = subparsers.add_parser("release", help="release a retired IPv6 address for reuse")
    release.add_argument("old_ipv6")
    args = parser.parse_args()

    try:
        if os.geteuid() != 0:
            raise PermissionError("Administrative updates require root (sudo)")
        policy_path = guard.POLICY_PATH
        original = json.loads(policy_path.read_text())
        updated = make_updated_policy(original, args.action, args.old_ipv6,
                                      getattr(args, "new_ipv6", None))
        write_and_apply(original, updated, policy_path)
        print(f"Updated {policy_path}: {args.action} completed; enforce mode active")
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
