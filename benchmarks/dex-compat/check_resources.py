#!/usr/bin/env python3
# Modified by APIzero for ZDA. See NOTICE.
"""Compare independently stored CLI and real stdio MCP Android resource evidence."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
from threading import Timer
from zipfile import ZipFile

from check import invoke
from check_mcp import Mcp


def run(exe, server, apk, work):
    sample = work / "input"
    sample.mkdir()
    shutil.copyfile(apk, sample / "main.apk")
    with ZipFile(apk) as z:
        names = z.namelist()
        xml, arsc = (sample / name for name in ("AndroidManifest.xml", "resources.arsc"))
        for file in (xml, arsc):
            file.write_bytes(z.read(file.name))
    bad = sample / "broken.xml"
    bad.write_bytes(xml.read_bytes()[:-4])
    client = Mcp(server, work / "mcp", sample,
                 tools="core,materialize_member,android_xml,android_resources",
                 extra=("--no-local-session",), client="android-resources")
    timer = Timer(120, client.p.kill)
    timer.start()

    def rpc(tool, **kwargs):
        data, _, _, error = client.call(tool, **kwargs)
        assert not error, (tool, error)
        data.pop("untrusted_text", None)
        return data

    def cli(*args):
        return invoke(exe, *args, store=work / "cli")

    try:
        parent = rpc("inspect_artifact", path="main.apk", limit=16)["binary_id"]
        assert parent == sha256(apk.read_bytes()).hexdigest()
        children = []
        for file, kind in [(xml, "android_xml"), (arsc, "android_resources")]:
            index = names.index(file.name)
            member = rpc("materialize_member", binary_id=parent, index=index)
            cli_info = invoke(exe, "inspect", file)
            inspected = rpc("inspect_artifact", binary_id=member["binary_id"])
            assert member["binary_id"] == sha256(file.read_bytes()).hexdigest()
            assert member["kind"] == kind == cli_info["kind"] == inspected["observed"]["kind"]
            assert cli_info["android"] == inspected["observed"]["android"]
            assert inspected["status"] == ("complete" if file == xml else "partial")
            assert member["origin_id"]
            children.append({k: member[k] for k in ("binary_id", "origin_id")})
        manifest, table = children
        clipped, _, _, error = client.call("android_xml", **manifest, max_reply_bytes=1024)
        assert error and clipped["status"] == "reply_budget_too_small"
        assert clipped["required_bytes"] > 1024 and clipped["retry_offset"] == 0
        recovered = rpc("android_xml", **manifest, max_reply_bytes=clipped["required_bytes"])
        assert recovered["rows"] and recovered["origin_id"] == manifest["origin_id"]
        _, _, _, error = client.call("android_xml", binary_id=manifest["binary_id"],
                                    origin_id=table["origin_id"])
        assert error
        assert rpc("inspect_artifact", path="broken.xml")["status"] == "failed"
        assert invoke(exe, "inspect", bad)["android"]["status"] == "failed"
        rows = []
        while True:
            page = rpc("android_xml", **manifest, offset=len(rows), limit=2)
            assert page.pop("origin_id") == manifest["origin_id"]
            source = ("--binary-id", manifest["binary_id"]) if rows else ("--path", xml)
            assert page == cli("android-xml", *source, "--offset", len(rows), "--limit", 2)
            if not rows:
                assert page == rpc("android_xml", path=xml.name, limit=2)
            rows.extend(page["rows"])
            if page["next_offset"] is None:
                break
            assert len(rows) == page["next_offset"] < 128
        direct = page["summary"]["manifest"]
        assert direct["package"]["string"]["text"] == "zword.fixture"
        assert direct["min_sdk"]["value_data"] == 28 and direct["target_sdk"]["value_data"] == 35
        assert direct["has_code"]["value_type"] == 0x12 and direct["has_code"]["value_data"] != 0
        assert direct["label"]["value_type"] == 1
        numeric = hex(direct["label"]["value_data"])
        summary = rpc("android_resources", **table, summary_only=True)
        assert summary.pop("origin_id") == table["origin_id"]
        assert summary == cli("android-resources", "--path", arsc, "--summary-only")
        pin = summary["resource_id"]
        cli_pin = ("--binary-id", table["binary_id"], "--resource-id", pin)
        match = rpc("android_resources", **table, resource_id=pin, numeric_id=numeric)
        assert match.pop("origin_id") == table["origin_id"]
        assert match == cli("android-resources", *cli_pin, "--numeric-id", numeric)
        assert match["match_count"] == 1
        resource = match["rows"][0]["value"]
        assert resource["value_type"] == 3
        items = []
        while True:
            piece = rpc("android_resources", **table, resource_id=pin, offset=len(items), limit=3)
            assert piece.pop("origin_id") == table["origin_id"]
            assert piece == cli("android-resources", *cli_pin, "--offset", len(items), "--limit", 3)
            items.extend(piece["rows"])
            if piece["next_offset"] is None:
                break
            assert piece["rows"] and len(items) == piece["next_offset"] <= summary["row_count"]
        label = [row["text"] for row in items if row["kind"] == "string"
                 and row["pool_offset"] == resource["string_pool_offset"]
                 and row["index"] == resource["value_data"]]
        assert label == ["Zword JNI probe"]
        return {"binary_id": parent, "members": children, "resource_id": pin, "label_id": numeric,
                "label": label[0], "xml_rows": len(rows), "arsc_rows": len(items),
                "bad_origin_rejected": True, "truncation_detected": True, "budget_retried": True,
                "cli": sha256(exe.read_bytes()).hexdigest(),
                "server": sha256(server.read_bytes()).hexdigest()}
    finally:
        timer.cancel()
        client.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "server", "apk", "out"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="zda-resource-check-") as directory:
        result = run(args.exe.resolve(), args.server.resolve(), args.apk.resolve(), Path(directory))
    with args.out.open("x", encoding="utf-8") as out:
        json.dump(result, out, indent=2)
        out.write("\n")
    print(result["xml_rows"], result["arsc_rows"], result["label_id"], result["label"])
