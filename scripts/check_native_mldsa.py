"""Cross-sign and cross-verify ML-DSA with pinned libxmlsec and xml-sec CLIs."""
import json
import subprocess
import sys
from pathlib import Path

from lxml import etree

from xmlsec_vectors.common import ROOT
from xmlsec_vectors.native_xml import named_document, private_pem, public_pem


def main():
    if len(sys.argv) != 4:
        raise SystemExit("usage: python -m scripts.check_native_mldsa LIBXMLSEC1 RUST_XMLSEC1 NEW_OUTPUT_DIRECTORY")
    libxmlsec, rust, output = (Path(value).resolve() for value in sys.argv[1:])
    output.mkdir(mode=0o700)
    programs = {"libxmlsec": libxmlsec, "xml-sec": rust}
    primitives = {v["id"]: v for v in json.loads((ROOT / "vectors/primitives.json").read_text())["vectors"]}
    fixtures = json.loads((ROOT / "vectors/extended-xml-signatures.json").read_text())["vectors"]

    def invoke(name, command, args, document, *, reject=False):
        options = ["--enabled-reference-uris", "same-doc"] if name == "libxmlsec" else []
        result = subprocess.run([programs[name], command, "--id-attr:Id", "Payload",
                                 *options, *args, document], capture_output=True, text=True, timeout=30)
        if reject:
            assert result.returncode > 0, (result.returncode, result.stderr)
        elif result.returncode:
            raise RuntimeError(f"{name} {command}: {result.stderr}")

    count = 0
    for fixture in fixtures:
        pid = fixture["primitive_id"]
        if not pid.startswith("ml-dsa-"):
            continue
        dest = output / pid
        dest.mkdir()
        pem, public, source = (dest / name for name in ("private.pem", "public.pem", "source.xml"))
        pem.write_text(private_pem(primitives[pid]))
        public.write_text(public_pem(primitives[pid]))
        source.write_bytes(etree.tostring(named_document(fixture)))
        for producer, consumer in (("libxmlsec", "xml-sec"), ("xml-sec", "libxmlsec")):
            signed = dest / f"{producer}.xml"
            invoke(producer, "--sign", ["--privkey-pem:fixture-key", pem, "--output", signed], source)
            invoke(consumer, "--verify", ["--pubkey-pem:fixture-key", public], signed)
            doc = etree.parse(str(signed))
            doc.find("Payload").text = "tampered"
            tampered = dest / f"{producer}-tampered.xml"
            doc.write(str(tampered))
            invoke(consumer, "--verify", ["--pubkey-pem:fixture-key", public], tampered, reject=True)
            print(f"PASS {pid} {producer} -> {consumer}; altered payload rejected")
            count += 1
    assert count == 12, f"expected six fixtures × two directions; got {count}"


if __name__ == "__main__":
    main()
