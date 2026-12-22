"""Check a single Pod JSON document from stdin against the Edama public key."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys


def verify(ref, key):
    result = subprocess.run(
        ["cosign", "verify", "--key", str(key), "--new-bundle-format=false",
         "--insecure-ignore-tlog=true", "--output", "json", ref],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=True,
    )
    claims = json.loads(result.stdout)
    return any(re.fullmatch("[0-9a-f]{64}", str((item.get("optional") or {}).get("edama.approval", "")))
               for item in claims)


def inspect(pod, key):
    if pod.get("kind") != "Pod" or pod.get("status", {}).get("phase") != "Running":
        raise ValueError("Expected one running Pod")
    if not pod["spec"].get("containers"):
        raise ValueError("Missing container specifications")
    cache = {}
    results = []
    for prefix in ("", "init", "ephemeral"):
        spec_key = prefix+"Containers" if prefix else "containers"
        status_key = prefix+"ContainerStatuses" if prefix else "containerStatuses"
        by_name = {item["name"]:item for item in pod["status"].get(status_key, [])}
        for spec in pod["spec"].get(spec_key, []):
            name, ref = spec["name"], spec["image"]
            status = by_name.pop(name, {})
            parsed = re.fullmatch(r"([a-z0-9][a-z0-9.-]*(?::[0-9]+)?/[a-z0-9][a-z0-9._/-]*)@(sha256:[a-f0-9]{64})",ref)
            image_id = status.get("imageID","")
            if not parsed:
                result="UNVERIFIED: a digest-pinned image is required"
            elif not image_id:
                result="UNVERIFIED: runtime image ID missing"
            elif image_id.split("@")[-1] != parsed[2]:
                result="UNVERIFIED: runtime ID differs from the pinned manifest"
            else:
                try:
                    if ref not in cache:
                        cache[ref]=verify(ref,key)
                    result="VERIFIED" if cache[ref] else "UNVERIFIED: no Edama approval annotation"
                except (OSError, subprocess.SubprocessError, ValueError, TypeError, AttributeError):
                    result="UNVERIFIED: registry access, signature or tool check failed"
            results.append((name,result))
        results.extend((name,"UNVERIFIED: runtime entry absent from spec") for name in by_name)
    return results


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--key",type=Path,required=True)
    args=parser.parse_args()
    try:
        rows=inspect(json.load(sys.stdin),args.key.resolve(strict=True))
    except (KeyError,TypeError,ValueError,OSError,AttributeError):
        parser.error("Supply a running Pod JSON and an existing public key.")
    for name,status in rows:
        print(json.dumps(name),status)
    sys.exit(0 if rows and all(status=="VERIFIED" for _,status in rows) else 1)
