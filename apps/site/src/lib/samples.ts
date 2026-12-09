export const fetchCommand = "zig fetch --save git+https://github.com/dbrrt/swivy.git";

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
${tableRow("musl", "1.2.5-r0", "MEDIUM", "not fixed", "CVE-2024-0003")}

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

export const scanJson = "swivy scan alpine:3.20 --format json";

export const scanTar = "swivy scan --tar alpine.tar";

export const scanOci = "swivy scan --oci-layout <dir>";

export const scanFs = "swivy scan --fs <dir>";

export const scanRepo = "swivy scan --repo <path-or-url>";

export const scanSbom = "swivy scan --sbom <file>";

export const buildBinary = "moon run swivy:build";
