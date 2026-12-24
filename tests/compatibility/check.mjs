// T001. Read only the pinned Git objects and, on request, release metadata/packages.
// No service, live data directory, executable from a package or Git checkout is used.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { createReadStream, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(process.env.PSINA_SOURCE_ROOT || fileURLToPath(new URL("../../../", import.meta.url)));
const flags = new Set(process.argv.slice(2));
for (const flag of flags) assert(["--archives", "--github", "--download"].includes(flag), flag);
const repos = {
  LODEAUDIT: ["4beae06d2e43b2ebb720d4470fdaa0d449f22c64", "0.5.4"],
  POTaskUHA: ["1722ef2a9f364280ceec6e40b30970c8818248b3", "1.0.0-rc.3"],
  Shnir: ["cdb3ba18bc77a2ae24522a9b2268b4616ff817ed", "1.0.0-rc.1"],
  smelt: ["5732bbbcee61186d7b856f95466e7db84c2f7585", "1.2.2"],
};
const git = (repo, ...args) =>
  execFileSync("git", ["-C", join(root, repo), ...args], { encoding: "utf8" }).trim();
function evidence(repo, path, ...markers) {
  const src = git(repo, "show", repos[repo][0] + ":" + path);
  for (const marker of markers) assert(src.includes(marker), repo + "/" + path + " missing " + marker);
}
for (const [repo, [sha, version]] of Object.entries(repos)) {
  evidence(repo, (repo === "LODEAUDIT" ? "lode/" : "") + "Cargo.toml", 'version = "' + version + '"');
  const current = git(repo, "rev-parse", "HEAD");
  console.log(repo, version, sha, current === sha ? "at HEAD" : "different HEAD " + current);
}
for (const [repo, tag, sha] of [
  ["LODEAUDIT", "lode-v0.5.4", repos.LODEAUDIT[0]],
  ["LODEAUDIT", "desk-v0.5.3", "56160d595b6710e03dbbab955a7c15c27261dd1c"],
  ["LODEAUDIT", "unreal-v0.1.0", "62118e9103a5837af0ddbb981d32a60f9d193d78"],
  ["smelt", "v1.2.2", repos.smelt[0]],
]) assert.equal(git(repo, "rev-parse", "refs/tags/" + tag + "^{commit}"), sha);

evidence("LODEAUDIT", "desk/Cargo.toml", 'tag = "lode-v0.5.3"');
evidence("LODEAUDIT", "lode/crates/lode-meta/src/migrate.rs", "0009_password_change.sql", "0009_password_change.postgres.sql");
evidence("LODEAUDIT", "lode/crates/lode-server/src/auth/sso/mod.rs", ".to_lowercase()", "cfg.auto_create", "issue_token(");
evidence("LODEAUDIT", "lode/crates/lode-server/src/perm/eval.rs", "highest allow wins", "deny write still permits read");
evidence("POTaskUHA", "crates/potask-store/src/lib.rs", "SCHEMA_VERSION: i64 = 6");
evidence("POTaskUHA", "crates/potask-store/src/v1.sql", "PRIMARY KEY(project,user_id)", "team_id TEXT", "CREATE TABLE sessions");
evidence("POTaskUHA", "crates/potask-store/src/account.rs", "u.password_hash IS NOT NULL", "role=excluded.role,team_id=excluded.team_id");
evidence("POTaskUHA", "crates/potask-domain/src/lib.rs", '"task.get"', '!may_use("task.update", "viewer")');
evidence("Shnir", "crates/shnir-store/src/lib.rs", "version <= 4");
evidence("Shnir", "crates/shnir-store/src/schema.sql", "key_hash TEXT NOT NULL REFERENCES keys(digest)");
evidence("Shnir", "crates/shnir-ops/src/lib.rs", '"raw.read" => self.raw && matches!(self.role.as_str(), "reader" | "operator")');
evidence("smelt", "crates/smelter/src/server/store.rs", "version <= 9");
evidence("smelt", "crates/smelter/src/server.rs", "role == Role::Reader", "Method::GET | axum::http::Method::HEAD");
evidence("smelt", "docs/automation.md", "читатель видит результаты", "разных проектов");
console.log("Pinned sources and release tags OK");

const smelter = {
  "Smelter-1.2.2-windows-x64.zip": "5325de6035617e925376281673591805c9fc89f3e5c852510559a8d70f5708d7",
  "Smelter-1.2.2-linux-x64.tar.gz": "c485e88f96d157da80652ad530d235334260339d19855c903504afec8607e02b",
};
const lode = {
  "lode-server-0.5.4-x64.msi": "3bc82940d3f760ab404cfd1632817df5e2be6921b8c0f709072f0c50ade63071",
  "lode-server_0.5.4_amd64.deb": "4e07e6839f7c5bd6fea11a5ea23b5ece03a3d274675c6fa9fc45c1d719c0664e",
  "lode-0.5.4-x86_64-pc-windows-msvc.exe": "e91cb61a96753187e27fec8d60c222550aee5082dd46c89d23b96af21ed4e9be",
  "lode-0.5.4-x86_64-unknown-linux-musl": "a8cdd5262a60ea5df3b6f4e55e6ff2fe386b9ad7e420bde7d1ffbfa8dd487547",
};
async function digest(stream, name, expected) {
  const hash = createHash("sha256");
  for await (const bytes of stream) hash.update(bytes);
  assert.equal(hash.digest("hex"), expected, name);
  console.log("SHA-256 OK", name);
}
const manifest = (archive, path) => JSON.parse(execFileSync("tar", ["-xOf", archive, path], { encoding: "utf8" }));
if (flags.has("--archives")) {
  for (const [name, sha] of Object.entries(smelter))
    await digest(createReadStream(join(root, "smelt/releases/1.2.2", name)), name, sha);
  for (const [name, sha] of [
    ["Windows/shnir-win32-x64.tar.gz", "d39b3814e5c706ce9f920477e324ca792412e9888b4f0acdd83da22ac24fc4ef"],
    ["Linux/shnir-linux-x64.tar.gz", "454774789129b0b0f3a3920584c3c7579b803a61926a16bf1e253513671ef5ee"],
  ]) {
    const path = join(root, "Shnir/dist/1.0.0-rc.1", name);
    await digest(createReadStream(path), name, sha);
    const m = manifest(path, "package/manifest.json");
    assert.equal(m.version, repos.Shnir[1]);
    assert.equal(m.schema, 4);
    assert.equal(m.testOnly, true);
  }
  const dir = join(root, "POTaskUHA/target/candidate");
  const name = "potask-1.0.0-rc.3-win32-x64.zip";
  const path = join(dir, name);
  await digest(createReadStream(path), name, "984dda203e8bfb3a916f3eccacbf5b3f9c3ff69de88f20938a78408095a29540");
  const m = manifest(path, "manifest.json");
  assert.equal(m.version, repos.POTaskUHA[1]);
  assert.equal(m.schema, 6);
  const local = JSON.parse(readFileSync(join(dir, name.replace(".zip", ".a12.json")), "utf8"));
  const ci = JSON.parse(readFileSync(join(dir, "A12-1722ef2.json"), "utf8"));
  assert.equal(local.commit, "3106e2a7ec9cef25593a6dd09083d4cf637adc30");
  assert.equal(m.binary.sha256, local.sha256);
  assert.equal(ci.sha, repos.POTaskUHA[0]);
  const windows = ci.results.find(item => item.platform === "Windows");
  assert.notEqual(windows.operator.binary, m.binary.sha256);
  console.log("POTaskUHA RC3: local and CI binaries differ as recorded");
}

if (flags.has("--github") || flags.has("--download")) {
  for (const [repo, tag, assets] of [
    ["UmpaLumpaCDCI", "v1.2.2", smelter], ["Lode", "lode-v0.5.4", lode],
  ]) {
    const r = await fetch("https://api.github.com/repos/hutler/" + repo + "/releases/tags/" + tag,
      { signal: AbortSignal.timeout(20000) });
    assert.equal(r.status, 200);
    const release = await r.json();
    assert.equal(release.tag_name, tag);
    assert.equal(release.draft || release.prerelease, false);
    for (const [name, sha] of Object.entries(assets)) {
      const asset = release.assets.find(a => a.name === name);
      assert.equal(asset?.digest, "sha256:" + sha, name);
      if (flags.has("--download")) {
        const url = "https://github.com/hutler/" + repo + "/releases/download/" + tag + "/" + name;
        const payload = await fetch(url, { signal: AbortSignal.timeout(120000) });
        assert.equal(payload.status, 200);
        await digest(payload.body, name, sha);
      }
    }
    console.log("Published digests OK", repo, tag);
  }
}
