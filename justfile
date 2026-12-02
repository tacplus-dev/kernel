# Local development builds only — not used in CI/CD.

# tacplus runs in the build image tacplus.lock pins, by digest (tools/tacplus.sh);
# TACPLUS_BIN overrides it with a tacplus of your own.
TACPLUS := env_var_or_default("TACPLUS_BIN", "tools/tacplus.sh")

# The protoc `generate` pins, read from the one protobuf pin in pom.xml so the
# compiler and the runtime can never drift apart. protoc gencode declares a
# MINIMUM protobuf runtime version and the runtime refuses gencode newer than
# itself, so regenerating with whatever protoc is on PATH (Homebrew ships 36.1)
# against protobuf-java 4.36.0 does not fail with a version error: it fails as
# an ExceptionInInitializerError from the protobuf runtime check, several frames
# below anything that names a version, on most of the test suite at once.
PROTOBUF_VERSION := `sed -n 's:.*<protobuf.version>\(.*\)</protobuf.version>.*:\1:p' pom.xml`

default: generate

generate:
  #!/usr/bin/env bash
  set -euo pipefail
  # tacplus resolves protoc as PROTOC_BINARY, then PATH (tacplus
  # pkg/internal/tactype/config.go ResolveProtocBinary), so the env var covers
  # every protoc invocation it makes, descriptor parsing included. protoc reads
  # its well-known types from <binary>/../include, so the bin/include pair below
  # has to be assembled: the Maven protoc artifact is the bare executable, and
  # the matching .proto sources ship inside protobuf-java of the same version.
  case "$(uname -s)/$(uname -m)" in
    Darwin/arm64)   classifier=osx-aarch_64 ;;
    Darwin/x86_64)  classifier=osx-x86_64 ;;
    Linux/aarch64)  classifier=linux-aarch_64 ;;
    Linux/x86_64)   classifier=linux-x86_64 ;;
    *) echo "no pinned protoc for $(uname -s)/$(uname -m)" >&2; exit 1 ;;
  esac
  toolchain="$PWD/target/protoc"
  rm -rf "$toolchain"
  mkdir -p "$toolchain/bin" "$toolchain/include"
  mvn -q dependency:copy \
    -Dartifact=com.google.protobuf:protoc:{{PROTOBUF_VERSION}}:exe:"${classifier}" \
    -DoutputDirectory="$toolchain/bin"
  mv "$toolchain/bin/protoc-{{PROTOBUF_VERSION}}-${classifier}.exe" "$toolchain/bin/protoc"
  chmod +x "$toolchain/bin/protoc"
  mvn -q dependency:copy \
    -Dartifact=com.google.protobuf:protobuf-java:{{PROTOBUF_VERSION}}:jar \
    -DoutputDirectory="$toolchain"
  (cd "$toolchain/include" && unzip -oq "$toolchain/protobuf-java-{{PROTOBUF_VERSION}}.jar" 'google/protobuf/*.proto')
  export PROTOC_BINARY="$toolchain/bin/protoc"
  "$PROTOC_BINARY" --version
  {{TACPLUS}} build --tag latest

# Generated code is not fuzzed or proved here: tacplus verifies it once, on its
# kitchensink (tacplus-dev/roadmap decisions/kitchensink-verification-2026-10-27.md).
# A finding fails the recipe and Jazzer writes its input to server/crash-<sha1>:
# commit that file under server/src/test/resources/<package>/<Class>Inputs/<method>/
# with the fix, and `mvn verify`, which runs each fuzz test on its committed inputs,
# keeps it fixed. Jazzer fuzzes one test per JVM, so each runs in its own mvn.
# Fuzzes kernel's hand-written code: each @FuzzTest for the maxDuration it declares.
fuzz:
  #!/usr/bin/env bash
  set -euo pipefail
  targets="$(grep -rl --include='*.java' '@FuzzTest' server/src/test/java | sort | while read -r f; do
    awk -v class="$(basename "$f" .java)" '
      /@FuzzTest/ { pending = 1; next }
      pending && match($0, /void [A-Za-z0-9_]+\(/) { print class "#" substr($0, RSTART + 5, RLENGTH - 6); pending = 0 }
    ' "$f"
  done)"
  if [[ -z "$targets" ]]; then
    echo "fuzz: no @FuzzTest under server/src/test/java" >&2
    exit 1
  fi
  for target in $targets; do
    echo "fuzz: $target"
    JAZZER_FUZZ=1 mvn -B test -Dtest="$target" -Dsurefire.failIfNoSpecifiedTests=false
  done

# What every change must pass: regenerate from scratch with the pinned tacplus,
# check generation touched nothing under version control, then build and test.
# tacplus/target is removed first because the tacplus module skips generation
# whenever generated sources exist, so stale ones would otherwise be compiled.
# Then kernel's hand-written code is fuzzed (`fuzz`).
gates:
  #!/usr/bin/env bash
  set -euo pipefail
  rm -rf tacplus/target
  before="$(git status --porcelain -uall; git diff HEAD)"
  just generate
  after="$(git status --porcelain -uall; git diff HEAD)"
  if [[ "$before" != "$after" ]]; then
    echo "gates: generation changed files under version control:" >&2
    git status --short >&2
    exit 1
  fi
  mvn -B verify
  just fuzz

clean:
  rm -rf tacplus/target codegen/target server/target target server/.cifuzz-corpus server/crash-*
