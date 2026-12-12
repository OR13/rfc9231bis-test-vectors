#!/bin/sh
set -eu
umask 077

# The first argument must be a new output directory. Remaining arguments are
# Maven options (e.g. -s settings.xml); no existing checkout is modified.
[ "$#" -ge 1 ] || { echo "usage: $0 NEW_OUTPUT_DIRECTORY [MAVEN_OPTIONS...]" >&2; exit 2; }
mkdir -- "$1"
output=$(cd "$1" && pwd)
shift
corpus=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
source_dir="$output/santuario"
revision=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["commit"])' "$corpus/references/pqc-audit/santuario.json")

git init -q "$source_dir"
git -C "$source_dir" fetch --depth=1 "${SANTUARIO_SOURCE:-https://github.com/apache/santuario-xml-security-java.git}" "$revision"
git -C "$source_dir" checkout -q --detach FETCH_HEAD
test "$(git -C "$source_dir" rev-parse HEAD)" = "$revision"

cd "$corpus"
uv run --locked python -m xmlsec_vectors.santuario_interop public-key "$output/recipient.der"
mkdir "$output/reverse"
cp "$corpus/scripts/santuario/produce_reverse_fixture.py" "$output/reverse/"
python_path=$(uv run --locked python -c 'import sys; print(sys.executable)')
cp "$corpus/scripts/santuario/SantuarioInteropFixtureTest.java" \
    "$corpus/scripts/santuario/PythonReverseInteropTest.java" \
    "$source_dir/src/test/java/org/apache/xml/security/test/dom/encryption/"
(
    cd "$source_dir"
    "${MAVEN:-mvn}" "$@" -B -P bouncycastle -Dtest=SantuarioInteropFixtureTest,PythonReverseInteropTest \
        "-Dsantuario.interop.dir=$output" "-Dinterop.dir=$output/reverse" \
        "-Dinterop.python=$python_path" test
)
uv run --locked python -m xmlsec_vectors.santuario_interop verify "$output/ml-kem-768.xml"
