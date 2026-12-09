export const fetchCommand = "zig fetch --save git+https://github.com/dbrrt/swivy.git";

export const releaseDownload = `curl -fsSL -O https://github.com/dbrrt/swivy/releases/latest/download/swivy-x86_64-linux-musl.tar.gz
curl -fsSL -O https://github.com/dbrrt/swivy/releases/latest/download/SHA256SUMS
grep swivy-x86_64-linux-musl.tar.gz SHA256SUMS | sha256sum -c
tar -xzf swivy-x86_64-linux-musl.tar.gz`;

export const releaseLinuxArm = `curl -fsSL -O https://github.com/dbrrt/swivy/releases/latest/download/swivy-aarch64-linux-musl.tar.gz
grep swivy-aarch64-linux-musl.tar.gz SHA256SUMS | sha256sum -c
tar -xzf swivy-aarch64-linux-musl.tar.gz`;

export const releaseMac = `curl -fsSL -O https://github.com/dbrrt/swivy/releases/latest/download/swivy-aarch64-macos.tar.gz
grep swivy-aarch64-macos.tar.gz SHA256SUMS | shasum -a 256 -c
tar -xzf swivy-aarch64-macos.tar.gz`;

export const releaseQuarantine = "xattr -d com.apple.quarantine swivy";

export const binaryPath = "zig-out/bin/swivy";

export const buildZig = `const swivy_dep = b.dependency("swivy", .{
    .target = target,
    .optimize = optimize,
});
exe.root_module.addImport("swivy", swivy_dep.module("swivy"));
`;

export const pathDep = `.swivy = .{ .path = "../swivy" },`;

export const scanCommand = "swivy scan alpine:3.20";

export const scanReport = `target: image alpine:3.20
scanned 1 layer(s), 14 package(s)

no known vulnerabilities found
`;

function cell(value: string, width: number): string {
  return value.length >= width ? value : value + " ".repeat(width - value.length);
}

function tableRow(pkg: string, version: string, severity: string, fixed: string, id: string): string {
  return `${cell(pkg, 24)} ${cell(version, 16)} ${cell(severity, 10)} ${cell(fixed, 16)} ${id}`;
}

const tableHead = tableRow("PACKAGE", "VERSION", "SEVERITY", "FIXED VERSION", "VULNERABILITY");

export const scanOsCommand = "swivy scan debian:12";

export const scanOsReport = `target: image debian:12
scanned 4 layer(s), 92 package(s)

3 vulnerable package(s):

== OS packages ==
${tableHead}
${tableRow("openssl", "3.0.11", "CRITICAL", "3.0.15", "CVE-2024-0002")}
${tableRow("libssl3", "3.0.11", "HIGH", "3.0.15", "CVE-2024-0001")}
${tableRow("libc6", "2.36-9", "MEDIUM", "not fixed", "CVE-2024-0003")}

`;

export const scanRepoCommand = "swivy scan --repo .";

export const scanRepoReport = `target: repo .
scanned 1 layer(s), 18 package(s)

2 vulnerable package(s):

== app/package-lock.json ==
${tableHead}
${tableRow("leftpad", "1.0.0", "HIGH", "1.0.1", "GHSA-0000-0000-0000")}

== app/requirements.txt ==
${tableHead}
${tableRow("requests", "2.0.0", "LOW", "not fixed", "PYSEC-2024-1")}

`;

export const scanJsonCommand = "swivy scan debian:12 --format json";

export const scanJsonReport = `{
  "schema_version": 2,
  "target": { "kind": "image", "path": "debian:12", "commit": null },
  "layers_scanned": 4,
  "package_count": 92,
  "findings": [
    {
      "package": { "name": "openssl", "version": "3.0.11", "ecosystem": "debian" },
      "vulns": [
        {
          "id": "CVE-2024-0002",
          "severity_class": "critical",
          "fixed_version": "3.0.15"
        }
      ]
    }
  ],
  "os": { "family": "debian", "version": "12" }
}
`;

export const dbUpdate = "swivy db update";

export const dbDir = "$XDG_CACHE_HOME/swivy/db";

export const dbInspect = `swivy db status
swivy db verify
swivy db gc
swivy db rollback
swivy cache gc`;

export const formatFlag = "--format table|json|sarif|cyclonedx";

export const offlineScan = "swivy scan alpine:3.20 --offline";

export const exitCodeFlag = "--exit-code";

export const ignoreFile = ".swivyignore";

export const corailPath = "../corail";

export const scanJson = "swivy scan alpine:3.20 --format json";

export const scanTarCommand = "swivy scan --tar debian.tar";

export const scanTarReport = `target: image debian.tar
scanned 4 layer(s), 92 package(s)

1 vulnerable package(s):

== OS packages ==
${tableHead}
${tableRow("openssl", "3.0.11", "HIGH", "3.0.15", "CVE-2024-0001")}

`;

export const scanOciCommand = "swivy scan --oci-layout oci/";

export const scanOciReport = `target: image oci/
scanned 1 layer(s), 5 package(s)

no known vulnerabilities found
`;

export const scanFsCommand = "swivy scan --fs rootfs/";

export const scanFsReport = `target: fs rootfs/
scanned 1 layer(s), 14 package(s)

1 vulnerable package(s):

== OS packages ==
${tableHead}
${tableRow("busybox", "1.36.1", "MEDIUM", "not fixed", "CVE-2024-0003")}

`;

export const scanSbomCommand = "swivy scan --sbom bom.json";

export const scanSbomReport = `target: sbom bom.json
scanned 1 layer(s), 1 package(s)

1 vulnerable package(s):

== OS packages ==
${tableHead}
${tableRow("openssl", "3.0.11", "CRITICAL", "3.0.15", "CVE-2024-0002")}

`;

export const scanSarifCommand = "swivy scan debian:12 --format sarif";

export const scanSarifReport = `{
  "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "swivy",
          "informationUri": "https://github.com/dbrrt/swivy",
          "version": "0.0.0",
          "rules": [
            {
              "id": "CVE-2024-0002",
              "shortDescription": { "text": "CVE-2024-0002" }
            }
          ]
        }
      },
      "results": [
        {
          "ruleId": "CVE-2024-0002",
          "ruleIndex": 0,
          "level": "error",
          "message": { "text": "CVE-2024-0002 affects openssl 3.0.11" }
        }
      ]
    }
  ]
}
`;

export const scanCyclonedxCommand = "swivy scan debian:12 --format cyclonedx";

export const scanCyclonedxReport = `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "version": 1,
  "metadata": {
    "timestamp": "2026-09-25T00:00:00Z",
    "tools": {
      "components": [
        { "type": "application", "name": "swivy", "version": "0.0.0" }
      ]
    }
  },
  "components": [
    {
      "type": "library",
      "bom-ref": "pkg:deb/openssl@3.0.11",
      "name": "openssl",
      "version": "3.0.11"
    }
  ],
  "vulnerabilities": [
    {
      "id": "CVE-2024-0002",
      "source": { "name": "OSV" },
      "ratings": [ { "severity": "critical" } ],
      "affects": [ { "ref": "pkg:deb/openssl@3.0.11" } ]
    }
  ]
}
`;

export const scanTar = "swivy scan --tar alpine.tar";

export const scanOci = "swivy scan --oci-layout <dir>";

export const scanFs = "swivy scan --fs <dir>";

export const scanRepo = "swivy scan --repo <path-or-url>";

export const scanSbom = "swivy scan --sbom <file>";

export const buildBinary = "moon run swivy:build";
