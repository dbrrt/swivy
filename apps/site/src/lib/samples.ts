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

export const dbUpdate = "swivy db update";

export const scanJson = "swivy scan alpine:3.20 --format json";

export const scanTar = "swivy scan --tar alpine.tar";

export const scanOci = "swivy scan --oci-layout <dir>";

export const scanFs = "swivy scan --fs <dir>";

export const scanRepo = "swivy scan --repo <path-or-url>";

export const scanSbom = "swivy scan --sbom <file>";

export const buildBinary = "moon run swivy:build";
