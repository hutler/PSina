import test from "node:test";
import assert from "node:assert/strict";
import { assertPreserved, baselines } from "./baseline.mjs";

const [sqlite, postgres, potask] = baselines();
function byId(table, id) {
  const matches = table.filter(row => row.id === id);
  assert.equal(matches.length, 1, "Missing or ambiguous row " + id);
  return matches[0];
}

test("T101: same history, distinct Lode installations and exact 64-bit IDs", () => {
  assert.deepEqual(sqlite.installation, { id: "lode-sq", database: "sqlite", id_type: "INTEGER", text_order: "BINARY" });
  assert.deepEqual(postgres.installation, { id: "lode-pg", database: "postgresql", id_type: "BIGINT", text_order: "C" });
  assert.deepEqual(sqlite.rows, postgres.rows);
  assert.notEqual(sqlite.rows, postgres.rows);
  assert.throws(() => assertPreserved(sqlite, postgres), /installation/);
  for (const snapshot of [sqlite, postgres]) {
    assert.equal(snapshot.version, "0.5.4");
    assert.deepEqual(snapshot.schemas, { core: 9, locks: 1, shelves: 1 });
    const { principal, token } = snapshot.rows;
    const bot = byId(principal, "9007199254740993");
    assert.equal(bot.kind, "agent");
    assert.equal(byId(principal, bot.owner_id).kind, "user");
    assert.equal(byId(token, "62").principal_id, bot.id);
    assert.equal(byId(token, "61").principal_id, "10");
  }
});

for (const snapshot of [sqlite, postgres]) {
  const { rows, installation, candidates } = snapshot;
  test("T101 " + installation.database + ": email is ambiguous, external subjects are case-sensitive", () => {
    const [a, b, unseen] = candidates;
    assert.equal(snapshot.legacy_oidc.auto_create, false);
    assert.equal(snapshot.legacy_oidc.user_claim, "email");
    assert.equal(a.issuer, b.issuer);
    assert.notEqual(a.sub, b.sub);
    assert.equal(a.sub.toLowerCase(), b.sub.toLowerCase());
    assert.equal(a.email, b.email);
    assert.equal(byId(rows.principal, "10").sso_id, a.email);
    assert.equal(rows.principal.filter(p => p.sso_id === a.email).length, 1);
    assert(!rows.principal.some(p => p.sso_id === unseen.email));
  });

  test("T101 " + installation.database + ": explicit denied path, group, lock and both shelf states", () => {
    const { principal, grp, grp_member, acl, revision } = rows;
    const [group] = grp;
    const actor = byId(principal, "10");
    assert.deepEqual(grp_member, [{ grp_id: group.id, principal_id: actor.id }]);
    const [allow, deny] = acl;
    for (const rule of [allow, deny]) {
      assert.equal(byId(rows.depot, rule.depot_id).name, "Tide");
      assert.equal(rule.branch_glob, "main");
    }
    assert.deepEqual([allow.subject_kind, allow.subject_id, allow.effect, allow.level, allow.path_glob],
      ["group", group.id, "allow", "write", "Content/Environment/**"]);
    assert.deepEqual([deny.subject_kind, deny.subject_id, deny.effect, deny.level, deny.path_glob],
      ["user", actor.id, "deny", "read", "Content/Characters/**"]);

    const [submitted, open] = rows.mod_shelves_shelf;
    assert.equal(submitted.state, "submitted");
    assert.equal(open.state, "open");
    assert.equal(open.submitted_rev, null);
    const [lock] = rows.mod_locks_lock;
    assert.equal(lock.owner_id, actor.id);
    assert.equal(lock.branch_id, open.branch_id);
    assert.equal(lock.depot_id, open.depot_id);
    for (const shelf of [submitted, open]) {
      const branch = byId(rows.branch, shelf.branch_id);
      assert.equal(branch.depot_id, shelf.depot_id);
      assert.equal(branch.name, "main");
      assert.equal(shelf.owner_id, actor.id);
      assert(revision.some(r => r.depot_id === shelf.depot_id && r.branch_id === shelf.branch_id && r.num === shelf.base_rev));
      const change = rows.mod_shelves_change.find(row => row.shelf_id === shelf.id);
      assert(change.path.startsWith("Content/Environment/"));
      if (shelf === open) assert.equal(change.path, lock.path);
    }
    const rev = revision.find(r => r.depot_id === submitted.depot_id && r.num === submitted.submitted_rev);
    assert.equal(rev.author_id, submitted.owner_id);
    assert.equal(byId(principal, rev.submitter_id).name, "reviewer");
    assert.equal(rev.num, open.base_rev);
  });
}

// Test oracle only. A null password alone cannot decide activation in schema 6.
function classify(snapshot, user) {
  const invited = snapshot.rows.invitations.some(i => i.user_id === user.id && i.expires > snapshot.at_seconds);
  const external = snapshot.confirmed_activations.some(a => a.user_id === user.id && a.proof_id);
  const states = [user.owner_id !== null, user.has_password, invited, external];
  if (states.filter(Boolean).length !== 1) return "review";
  return ["agent", "local", "pending", "external"][states.indexOf(true)];
}

test("T111: invited owner, active owner, external user and agent remain distinct", () => {
  assert.equal(potask.schema, 6);
  assert.equal(potask.version, "1.0.0-rc.3");
  const { users, members, sessions } = potask.rows;
  const states = Object.fromEntries(users.map(u => [u.id, classify(potask, u)]));
  assert.deepEqual(states, { "u-owner": "local", "u-invite": "pending", "u-sso": "external", "u-bot": "agent" });
  const owners = members.filter(m => m.project === "tide" && m.role === "owner");
  assert.equal(owners.length, 2);
  assert.deepEqual(owners.filter(m => ["local", "external"].includes(states[m.user_id])).map(m => m.user_id), ["u-owner"]);
  assert(!sessions.some(s => s.user_id === "u-invite"));
  assert(sessions.some(s => s.user_id === "u-owner" && s.project === null && s.expires > potask.at_seconds));
  const unknown = structuredClone(potask);
  unknown.confirmed_activations = [];
  assert.equal(classify(unknown, byId(users, "u-sso")), "review");
  unknown.at_seconds = potask.rows.invitations[0].expires;
  assert.equal(classify(unknown, byId(users, "u-invite")), "review");
  unknown.confirmed_activations = [{ user_id: "u-owner", proof_id: "conflict" }];
  assert.equal(classify(unknown, byId(users, "u-owner")), "review");
});

test("T111: task authorship, assignment, scope and pending proposal are linked", () => {
  const { users, projects, teams, members, sessions, tasks, audit, comments, assignments, proposals } = potask.rows;
  const task = byId(tasks, "t-42");
  assert.equal(task.key, "TIDE-42");
  assert.equal(byId(projects, task.project).key, "TIDE");
  const member = members.find(m => m.project === task.project && m.user_id === task.fields.assignee_id);
  assert.equal(member.user_id, "u-sso");
  assert.equal(member.team_id, task.fields.team_id);
  assert.equal(byId(teams, member.team_id).project, task.project);
  const [proposal] = proposals;
  const submitted = byId(assignments, proposal.assignment);
  const running = byId(assignments, "job-2");
  const agent = byId(users, proposal.agent);
  assert.equal(agent.owner_id, "u-owner");
  for (const row of [proposal, submitted, running, ...audit, ...comments]) {
    assert.equal(row.task, task.id);
    assert.equal(row.project, task.project);
  }
  assert.equal(audit.find(row => row.action === "task.create").actor, "u-owner");
  assert.equal(audit.find(row => row.action === "proposal.create").actor, agent.id);
  assert.equal(comments[0].author, "u-owner");
  assert.equal(submitted.agent, agent.id);
  assert.deepEqual([submitted.status, submitted.generation, submitted.lease_until], ["submitted", 2, null]);
  assert.equal(proposal.expected_revision, task.revision);
  assert.deepEqual([proposal.decision, proposal.decided_by, proposal.comment, proposal.superseded], [null, null, null, 0]);
  assert.equal(running.agent, agent.id);
  assert.deepEqual([running.status, running.generation], ["running", 4]);
  const session = sessions.find(s => s.user_id === agent.id && s.project === running.project);
  for (const op of ["assignment.claim", "assignment.submit", "proposal.create"]) assert(session.scopes.includes(op));
  assert(!session.scopes.includes("proposal.decide"));
  assert(running.lease_until > potask.at_seconds);
  assert(running.lease_until <= Math.min(running.deadline, session.expires, potask.at_seconds + 300));
});

test("Projection comparison ignores row order and credential rotation, detects lost and altered rows", () => {
  for (const before of baselines()) {
    const after = structuredClone(before);
    for (const table of Object.values(after.rows)) table.reverse();
    if (after.product === "lode") after.rows.token = [];
    else after.rows.sessions = [];
    assertPreserved(before, after);
    const fields = before.product === "lode" ?
      { revision: "author_id", acl: "path_glob", mod_locks_lock: "owner_id", mod_shelves_shelf: "version" } :
      { comments: "author", assignments: "generation", proposals: "decision", members: "role" };
    for (const [table, column] of Object.entries(fields)) {
      const changed = structuredClone(after);
      const rows = changed.rows[table];
      rows[0][column] = "changed";
      assert.throws(() => assertPreserved(before, changed), /Changed migration baseline/);
      rows.shift();
      assert.throws(() => assertPreserved(before, changed), /Changed migration baseline/);
    }
  }
});

test("The synthetic data omits credential material and real addresses", () => {
  const data = JSON.stringify(baselines());
  assert.doesNotMatch(data, /"(?:password|password_hash|secret|digest|hash|bearer|cookie|private_key|access_token)"\s*:/i);
  for (const [, host] of data.matchAll(/@([a-z0-9.-]+)/gi)) assert.equal(host, "example.test");
});
