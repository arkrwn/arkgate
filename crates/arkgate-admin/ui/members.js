// Members, groups, and the reference of roles and permissions. Each page
// returns the nodes of a page. Text from the server reaches the page as text
// nodes only. The API wants the password of the admin with every change, so
// every change asks for it inside its dialog.
import { api, el, go, me, say } from "/app.js";
import { confirmDialog, empty, facts, field, guardLeave, head, icon, iconButton, info, listControls, mono, notice, overflow, panel, plural, row, state as badge, table, tag, when } from "/parts.js";
import { ACTIONS } from "/views.js";

const enc = encodeURIComponent;
const decode = (text) => {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
};
const METHOD = { password: "Password", oidc: "OpenID Connect" };
const DISPLAY = 64;
const NOTE = 280;
const never = (seconds, none = "Never") => (seconds ? when(seconds) : el("span", { class: "soft" }, none));
const named = (m) => el("span", { class: "m-name" }, el("strong", {}, m.name), m.display ? el("small", {}, m.display) : null);
const tags = (list, none) => (list.length ? el("span", {}, list.map((one) => tag(one))) : el("span", { class: "soft" }, none));
const rank = (m) => (m.disabled ? 2 : m.must_change ? 1 : 0);
const standing = (m) => (m.disabled ? badge("bad", "Disabled") : m.must_change ? badge("warn", "Must change password") : badge("good", "Enabled"));
const back = (path, label) => el("a", { class: "m-back", href: `#/${path}` }, label);
const actions = (...buttons) => el("td", { class: "actions" }, el("span", { class: "icon-row" }, buttons.flat()));
const redraw = () => go(location.hash.slice(2));

/** An icon button. A reason makes it inert and the reason is said when it is pressed. */
function act(name, label, run, blocked = null, kind = "") {
  const button = iconButton(name, blocked ? `${label}. Not available: ${blocked}` : label, () => (blocked ? say(blocked) : run()), kind);
  if (blocked) button.setAttribute("aria-disabled", "true");
  return button;
}

/** Permission ids to the words of the reference, in the order of the server. */
const wordsOf = (ref) => {
  const label = new Map(ref.permissions.map((p) => [p.id, p.label]));
  return (ids) => ids.map((id) => label.get(id) ?? id);
};

/** A text input for a form field. */
const text = (attributes = {}) => el("input", { autocomplete: "off", autocapitalize: "none", spellcheck: "false", ...attributes });
const within = (max) => (value) => (value.length > max ? `Up to ${max} characters` : "");

/** Display name and note: the same two fields for adding and for editing. */
function profileFields(prefix, start = {}, limits = {}) {
  const shown = limits.display ?? DISPLAY;
  const memo = limits.note ?? NOTE;
  return {
    display: field(`${prefix}-display`, "Display name", text({ maxlength: shown, value: start.display ?? "" }), { bound: `Up to ${shown} characters`, info: "Shown next to the name. It is never used to sign in.", check: within(shown) }),
    note: field(`${prefix}-note`, "Note", text({ maxlength: memo, value: start.note ?? "" }), { bound: `Up to ${memo} characters`, info: "One line for the other admins.", check: within(memo) }),
  };
}

function passwordField(id, label, [low, high] = [12, 256]) {
  return field(id, label, el("input", { type: "password", autocomplete: "new-password", required: true, maxlength: high }), {
    bound: `${low} to ${high} characters`,
    check: (value) => (value.length < low || value.length > high ? `Use ${low} to ${high} characters` : ""),
  });
}

/** A group of check boxes that says what each one gives. */
function checks(legend, kind, list, held, help) {
  return el(
    "fieldset",
    { class: "checks" },
    el("legend", {}, legend, help ? info(legend, help) : null),
    list.map(({ value, label, text: more }) => {
      const box = el("input", { type: "checkbox", id: `${kind}-${value}`, value, "data-kind": kind, checked: held.includes(value) });
      return el("label", { for: `${kind}-${value}` }, box, el("span", {}, label, more ? el("small", {}, more) : null));
    }),
  );
}
const picked = (root, kind) => [...root.querySelectorAll(`input[data-kind="${kind}"]`)].filter((one) => one.checked).map((one) => one.value);

/** One check box with a label. */
function toggleBox(id, label, checked, more) {
  const box = el("input", { type: "checkbox", id, checked });
  return [box, el("div", { class: "checks" }, el("label", { for: id }, box, el("span", {}, label, more ? el("small", {}, more) : null)))];
}

/** What an account would be allowed to do with these roles and groups. */
function allowed(ref, own, roles, groups) {
  const held = new Set(["read"]);
  for (const role of roles) for (const id of ref.roles.find((r) => r.name === role)?.permissions ?? []) held.add(id);
  for (const name of groups) for (const id of own.find((g) => g.name === name)?.permissions ?? []) held.add(id);
  return held;
}

const roleChoices = (ref) => ref.roles.filter((r) => r.name !== "viewer").map((r) => ({ value: r.name, label: r.name, text: r.summary }));
const groupChoices = (own) => own.map((g) => ({ value: g.name, label: g.name, text: g.permissions.join(", ") }));
const ROLES_HELP = "Every member can read. Without a role it does nothing else.";

export async function members(parts, question) {
  if (parts[0]) return memberPage(decode(parts[0]));
  const [data, ref, groupData] = await Promise.all([api("GET", "members"), api("GET", "roles"), api("GET", "groups")]);
  const everyone = data.members;
  const known = [...new Set(everyone.flatMap((m) => m.groups))].sort();
  const tests = {
    status: (m, v) => (v === "enabled" ? !m.disabled && !m.must_change : v === "disabled" ? m.disabled : m.must_change),
    method: (m, v) => m.method === v,
    role: (m, v) => m.roles.includes(v),
    group: (m, v) => m.groups.includes(v),
  };
  const by = (m, key) => ({ name: m.name, method: m.method, roles: m.roles.join(","), groups: m.groups.join(","), status: rank(m), last: m.last_sign_in ?? 0 })[key];
  const holder = el("div");
  const list = listControls({
    path: "members",
    question,
    label: "members",
    sort: "name",
    change: () => draw(),
    filters: [
      { key: "status", label: "Status", options: [["", "Any status"], ["enabled", "Enabled"], ["disabled", "Disabled"], ["change", "Must change password"]] },
      { key: "method", label: "Sign-in method", options: [["", "Any sign-in"], ["password", "Password"], ["oidc", "OpenID Connect"]] },
      { key: "role", label: "Role", options: [["", "Any role"], ...ref.roles.map((r) => [r.name, r.name])] },
      { key: "group", label: "Group", options: [["", "Any group"], ...known.map((g) => [g, g])] },
    ],
  });
  const columns = [
    { key: "name", label: "Name" },
    { key: "method", label: "Sign-in" },
    { key: "roles", label: "Roles" },
    { key: "groups", label: "Groups" },
    { key: "status", label: "Status" },
    { key: "last", label: "Last sign-in" },
  ];
  function draw() {
    const s = list.state;
    const q = s.q.toLowerCase();
    const shown = everyone.filter((m) => (!q || `${m.name} ${m.display}`.toLowerCase().includes(q)) && Object.entries(tests).every(([key, test]) => !s[key] || test(m, s[key])));
    list.count(shown.length, everyone.length);
    if (!shown.length) return holder.replaceChildren(list.none(everyone.length, empty("No members", "Add the first member.")));
    const rows = list.sorted([...shown].sort((a, b) => a.name.localeCompare(b.name)), by).map((m) =>
      row(
        el("span", {}, el("a", { href: `#/members/${enc(m.name)}` }, named(m)), m.you ? tag("You") : null),
        METHOD[m.method] ?? m.method,
        tags(m.roles, "viewer"),
        tags(m.groups, "-"),
        standing(m),
        never(m.last_sign_in),
      ),
    );
    holder.replaceChildren(table(columns, rows, "Members", list));
  }
  draw();
  const unseen = everyone.filter((m) => !m.last_sign_in).length;
  const off = everyone.filter((m) => m.disabled).length;
  const line = `${plural(everyone.length, "member")}${unseen ? `, ${unseen} never signed in` : ""}${off ? `, ${off} disabled` : ""}.`;
  return [head("Members", line, el("button", { type: "button", class: "main", onclick: () => addMember(ref, groupData.groups, data.limits) }, "Add member")), list.bar, holder];
}

function addMember(ref, own, limits) {
  const name = field("m-new-name", "Name", text({ required: true, maxlength: 64 }), {
    bound: "1 to 64 characters",
    info: "Small letters, digits, dot, dash and underscore. The name cannot change later.",
    check: (value) => (/^[a-z0-9._-]{1,64}$/.test(value.trim()) ? "" : "Use small letters, digits, dot, dash or underscore"),
  });
  const { display, note } = profileFields("m-new", {}, limits);
  const secret = passwordField("m-new-secret", "First password", limits.password);
  const [force, forceNode] = toggleBox("m-new-force", "Must choose a new password at the first sign-in", true, "Recommended, since you know this password.");
  confirmDialog({
    title: "Add member",
    effects: ["A local account is made. It signs in with the password you give here."],
    fields: [name, display, note, secret, forceNode, checks("Roles", "role", roleChoices(ref), [], ROLES_HELP), own.length ? checks("Groups", "group", groupChoices(own), []) : null],
    label: "Add member",
    password: true,
    wide: true,
    work: async (form, password) => {
      const added = name.input.value.trim();
      await api("POST", "members", {
        password,
        name: added,
        display: display.input.value,
        note: note.input.value,
        roles: picked(form, "role"),
        groups: picked(form, "group"),
        new_password: secret.input.value,
        must_change: force.checked,
      });
      say(`The member ${added} is added.`);
      go(`members/${enc(added)}`);
    },
  });
}

// One member.

async function memberPage(name) {
  const [data, ref, groupData] = await Promise.all([api("GET", `members/${enc(name)}`), api("GET", "roles"), api("GET", "groups")]);
  const m = data.member;
  const local = m.method === "password";
  const again = () => go(`members/${enc(m.name)}`);
  const title = m.display ? `${m.display} (${m.name})` : m.name;

  // Why an action is not offered.
  const why = {
    you: "This is your account. Another admin changes it.",
    last: "This is the last enabled admin.",
    remote: "The sign-in provider decides this.",
  };
  const lines = [];
  if (m.you) lines.push(why.you);
  if (m.last_admin) lines.push(why.last);
  if (!local) lines.push("Roles and groups come from the sign-in provider, as of the last sign-in.");

  const profile = panel(
    "Profile",
    { tools: iconButton("edit", `Edit the profile of ${m.name}`, () => editProfile(m, again)) },
    facts(
      [
        ["Name", mono(m.name)],
        ["Display name", m.display],
        ["Note", m.note],
        ["Signs in with", METHOD[m.method] ?? m.method],
        ["Status", standing(m)],
        ["Added", m.created ? when(m.created) : "Not recorded"],
        ["Last sign-in", never(m.last_sign_in)],
        local ? ["Password changed", m.password_changed ? when(m.password_changed) : "Not recorded"] : null,
      ].filter(Boolean),
    ),
  );

  const lock = m.you ? why.you : !local ? why.remote : null;
  const rolesPanel = panel(
    "Roles and groups",
    { tools: act("edit", `Change the roles and groups of ${m.name}`, () => editRoles(m, ref, groupData.groups, again), lock) },
    facts([
      ["Roles", tags(m.roles, "viewer only")],
      ["Groups", tags(m.groups, "None")],
    ]),
  );

  const heldBy = new Map(m.permissions.map((p) => [p.permission, p.sources]));
  const sourceText = (s) => (s.kind === "all" ? "Every account" : s.kind === "role" ? `Role ${s.name}` : `Group ${s.name}`);
  const permissionRows = ref.permissions.map((p) => {
    const sources = heldBy.get(p.id);
    return row(
      el("span", {}, el("strong", {}, p.label), el("small", { class: "block soft" }, p.summary)),
      sources ? badge("good", "Allowed") : badge("", "Not allowed"),
      sources ? tags(sources.map(sourceText), "") : el("span", { class: "soft" }, "No role or group gives it"),
    );
  });
  const permissions = panel("What this member may do", {}, table(["Permission", "Now", "Given by"], permissionRows, "Effective permissions"));

  const sessionRows = data.sessions.map((s) =>
    row(when(s.created), when(s.seen), mono(s.peer ?? "Unknown"), actions(act("signout", `End the session from ${s.peer ?? "an unknown address"}`, () => endSessions(m, s.id, again), m.you ? why.you : null))),
  );
  const sessions = panel(
    "Sessions",
    { tools: act("signout", `End all sessions of ${m.name}`, () => endSessions(m, null, again, data.sessions.length), m.you ? why.you : !data.sessions.length ? "There is no open session." : null) },
    data.sessions.length ? table(["Signed in", "Last used", "From", { label: "Actions", sr: true }], sessionRows, "Sessions") : empty("No open sessions", ""),
  );

  const tokenRows = data.tokens.map((t) => row(t.name, t.scope, when(t.expires), never(t.used), actions(iconButton("trash", `Revoke the token ${t.name}`, () => revokeToken(m, t, again), "danger"))));
  const tokens = panel("Access tokens", {}, local && data.tokens.length ? table(["Name", "Scope", "Expires", "Last used", { label: "Actions", sr: true }], tokenRows, "Access tokens") : empty("No access tokens", ""));

  const auditRows = data.audit.map((e) => row(when(e.time), e.who, ACTIONS[e.action] ?? e.action, el("span", {}, e.target && e.target !== m.name ? mono(e.target) : null, e.detail ? ` ${e.detail}` : "")));
  const audit = panel(
    "Recent audit entries",
    { tools: el("a", { class: "button", href: "#/audit" }, "Audit log") },
    data.audit.length ? table(["When", "Who", "Action", "Detail"], auditRows, "Audit entries") : empty("No recent entries", ""),
  );

  const guard = m.you ? why.you : m.last_admin ? why.last : null;
  const only = m.you ? why.you : !local ? why.remote : null;
  const unavailable = (reason, run) => () => (reason ? say(reason) : run());
  const tools = el(
    "span",
    { class: "icon-row" },
    m.disabled ? act("enable", `Enable ${m.name}`, () => toggle(m, false, data.sessions.length, again), m.you ? why.you : null) : act("ban", `Disable ${m.name}`, () => toggle(m, true, data.sessions.length, again), guard),
    overflow(`More actions for ${m.name}`, [
      { label: "Reset password", icon: "lock", run: unavailable(only, () => reset(m, again)) },
      { label: "Require new password", icon: "unlock", run: unavailable(only, () => force(m, again)) },
      { label: "Remove member", icon: "trash", kind: "danger", run: unavailable(guard ?? (!local ? why.remote : null), () => remove(m)) },
    ]),
  );
  return [back("members", "Members"), head(title, standing(m), tools), lines.length ? notice("info", ...lines.map((line) => el("p", {}, line))) : null, profile, rolesPanel, permissions, sessions, tokens, audit];
}

function editProfile(m, again) {
  const { display, note } = profileFields("m-edit", m);
  confirmDialog({
    title: `Profile of ${m.name}`,
    effects: ["Only the text changes. The roles, the groups and the sign-in stay as they are."],
    fields: [display, note],
    label: "Save profile",
    password: true,
    work: async (_form, password) => {
      await api("POST", `members/${enc(m.name)}/profile`, { password, display: display.input.value, note: note.input.value });
      say("The profile is saved.");
      again();
    },
  });
}

function editRoles(m, ref, own, again) {
  const words = wordsOf(ref);
  const before = allowed(ref, own, m.roles, m.groups);
  const preview = el("div", { "aria-live": "polite" });
  const fields = [checks("Roles", "role", roleChoices(ref), m.roles, ROLES_HELP), own.length ? checks("Groups", "group", groupChoices(own), m.groups) : notice("info", "There are no groups yet. Make one on the Groups page."), preview];
  const update = (root) => {
    const after = allowed(ref, own, picked(root, "role"), picked(root, "group"));
    const gains = [...after].filter((id) => !before.has(id));
    const loses = [...before].filter((id) => !after.has(id));
    preview.replaceChildren(
      notice(
        after.has("accounts") && !before.has("accounts") ? "warn" : "info",
        el("p", {}, "After this change it may: ", tags(words([...after]), "")),
        gains.length ? el("p", {}, "Gains: ", tags(words(gains), "")) : null,
        loses.length ? el("p", {}, "Loses: ", tags(words(loses), "")) : null,
        !gains.length && !loses.length ? el("p", {}, "The permissions stay the same.") : null,
        after.has("accounts") && !before.has("accounts") ? el("p", {}, "The role admin can manage every member and group.") : null,
        before.has("accounts") && !after.has("accounts") ? el("p", {}, "This member loses the power to manage members and groups.") : null,
      ),
    );
  };
  const dialog = confirmDialog({
    title: `Roles and groups of ${m.name}`,
    effects: ["The sessions and access tokens of this member end, so it signs in again."],
    fields,
    label: "Save roles and groups",
    password: true,
    wide: true,
    work: async (form, password) => {
      await api("POST", `members/${enc(m.name)}/roles`, { password, roles: picked(form, "role"), groups: picked(form, "group") });
      say(`The roles and groups of ${m.name} are changed.`);
      again();
    },
  });
  const form = dialog.box.querySelector("form");
  form.addEventListener("change", () => update(form));
  update(form);
}

function toggle(m, off, open, again) {
  const remote = m.method !== "password";
  confirmDialog({
    title: off ? `Disable ${m.name}` : `Enable ${m.name}`,
    effects: off
      ? [
          remote ? "The sign-in provider's identity is refused at the next sign-in." : `${m.name} cannot sign in with its password.`,
          open ? `Its ${plural(open, "open session")} end now.` : "It has no open session.",
          "Its access tokens stop working at once and do not come back when it is enabled again.",
        ]
      : [`${m.name} can sign in again${remote ? " through the sign-in provider" : " with its password"}.`, "Old sessions and tokens stay ended."],
    label: off ? "Disable member" : "Enable member",
    kind: off ? "danger" : "main",
    password: true,
    work: async (_form, password) => {
      await api("POST", `members/${enc(m.name)}/${off ? "disable" : "enable"}`, { password });
      say(off ? `${m.name} is disabled.` : `${m.name} is enabled.`);
      again();
    },
  });
}

function reset(m, again) {
  const secret = passwordField("m-reset", "New password");
  const [force, forceNode] = toggleBox("m-reset-force", "Must choose another password at the next sign-in", true);
  confirmDialog({
    title: `Reset the password of ${m.name}`,
    effects: ["The password is replaced at once. It is not shown again.", "Its sessions and access tokens end."],
    fields: [secret, forceNode],
    label: "Reset password",
    password: true,
    work: async (_form, password) => {
      await api("POST", `members/${enc(m.name)}/reset-password`, { password, new_password: secret.input.value, must_change: force.checked });
      say(`The password of ${m.name} is reset.`);
      again();
    },
  });
}

function force(m, again) {
  confirmDialog({
    title: `Require a new password from ${m.name}`,
    effects: ["The next sign-in only lets it choose a new password.", "Its sessions and access tokens end now."],
    label: "Require new password",
    password: true,
    work: async (_form, password) => {
      await api("POST", `members/${enc(m.name)}/force-change`, { password });
      say(`${m.name} has to choose a new password at the next sign-in.`);
      again();
    },
  });
}

function remove(m) {
  const typed = field("m-remove-name", `Type ${m.name} to confirm`, text({ required: true, maxlength: 80 }), { check: (value) => (value === m.name ? "" : "The name does not match") });
  confirmDialog({
    title: `Remove ${m.name}`,
    text: `The account ${m.name} is gone for good.`,
    effects: ["It cannot sign in, and its sessions and access tokens end.", "Its entries in the audit log stay.", "Adding the same name again makes a new account with no history."],
    fields: typed,
    label: "Remove member",
    kind: "danger",
    password: true,
    work: async (_form, password) => {
      await api("POST", `members/${enc(m.name)}/remove`, { password });
      say(`The member ${m.name} is removed.`);
      go("members");
    },
  });
}

function endSessions(m, id, again, count = 1) {
  confirmDialog({
    title: id ? `End a session of ${m.name}` : `End all sessions of ${m.name}`,
    effects: [id ? "That browser is signed out at once." : `${plural(count, "browser")} signed out at once.`, "The member can sign in again unless it is disabled."],
    label: id ? "End session" : "End all sessions",
    password: true,
    work: async (_form, password) => {
      await api("POST", `members/${enc(m.name)}/end-sessions`, id ? { password, id } : { password });
      say("The sessions are ended.");
      again();
    },
  });
}

function revokeToken(m, token, again) {
  confirmDialog({
    title: `Revoke the token ${token.name}`,
    text: `Programs that use the token ${token.name} stop working at once.`,
    effects: ["The token cannot be brought back. The member can make a new one."],
    label: "Revoke token",
    kind: "danger",
    password: true,
    work: async (_form, password) => {
      await api("POST", `members/${enc(m.name)}/revoke-token`, { password, id: token.id });
      say("The token is revoked.");
      again();
    },
  });
}

// Groups.

export async function groups(parts, question) {
  if (parts[0]) return groupPage(decode(parts[0]));
  const [data, people, ref] = await Promise.all([api("GET", "groups"), api("GET", "members"), api("GET", "roles")]);
  const words = wordsOf(ref);
  const count = (name, built) => people.members.filter((m) => (built ? m.roles.includes(name) : m.groups.includes(name))).length;
  const items = [
    ...data.groups.map((g) => ({ name: g.name, built: false, ids: g.permissions, changed: g.changed })),
    ...data.built_in.map((g) => ({ name: g.name, built: true, ids: g.permissions, changed: 0 })),
  ].map((g) => ({ ...g, members: count(g.name, g.built), allows: words(g.ids.filter((id) => id !== "read")) }));
  const holder = el("div");
  const list = listControls({
    path: "groups",
    question,
    label: "groups",
    sort: "name",
    change: () => draw(),
    filters: [{ key: "kind", label: "Kind", options: [["", "Any kind"], ["own", "Own groups"], ["built", "Built-in roles"]] }],
  });
  const by = (g, key) => ({ name: g.name, kind: g.built ? "built-in" : "own", members: g.members, allows: g.allows.join(","), changed: g.changed })[key];
  const columns = [
    { key: "name", label: "Name" },
    { key: "kind", label: "Kind" },
    { key: "members", label: "Members", num: true },
    { key: "allows", label: "Allows besides reading" },
    { key: "changed", label: "Changed" },
    { label: "Actions", sr: true },
  ];
  function draw() {
    const s = list.state;
    const q = s.q.toLowerCase();
    const shown = items.filter((g) => (!q || g.name.toLowerCase().includes(q)) && (!s.kind || (s.kind === "built") === g.built));
    list.count(shown.length, items.length);
    if (!shown.length) return holder.replaceChildren(list.none(items.length, empty("No groups", "Make the first group.")));
    const rows = list.sorted([...shown].sort((a, b) => a.name.localeCompare(b.name)), by).map((g) =>
      row(
        el("a", { href: `#/groups/${enc(g.name)}` }, g.name),
        g.built ? "Built-in role" : "Own group",
        el("td", { class: "num" }, String(g.members)),
        tags(g.allows, "Read only"),
        g.built ? el("span", { class: "soft" }, "Fixed") : never(g.changed),
        actions(
          g.built
            ? iconButton("chevron", `Open the role ${g.name}`, () => go(`groups/${enc(g.name)}`))
            : [
                iconButton("edit", `Edit the permissions of the group ${g.name}`, () => go(`groups/${enc(g.name)}`)),
                act("trash", `Remove the group ${g.name}`, () => removeGroup(g.name, redraw), g.members ? "Take the members out first." : null, "danger"),
              ],
        ),
      ),
    );
    holder.replaceChildren(table(columns, rows, "Groups", list));
  }
  draw();
  const own = items.filter((g) => !g.built).length;
  const line = own ? `${plural(items.length, "group")}, ${own} of them your own.` : `${plural(items.length, "role")} and no group of your own yet.`;
  return [head("Groups", line, el("button", { type: "button", class: "main", onclick: () => newGroup(ref) }, "New group")), list.bar, holder];
}

function newGroup(ref) {
  const name = field("m-group-name", "Name", text({ required: true, maxlength: 64 }), {
    bound: "1 to 64 characters",
    info: "Small letters, digits, dash and underscore.",
    check: (value) => (/^[a-z0-9_-]{1,64}$/.test(value.trim()) ? "" : "Use small letters, digits, dash or underscore"),
  });
  const choices = ref.permissions.filter((p) => p.group).map((p) => ({ value: p.id, label: p.label, text: p.summary }));
  confirmDialog({
    title: "New group",
    effects: ["The group starts empty. Add members on its page."],
    fields: [name, checks("Permissions", "permission", choices, [], "Reading comes with every account. The power over members stays with the role admin.")],
    label: "Create group",
    password: true,
    wide: true,
    work: async (form, password) => {
      const permissions = picked(form, "permission");
      if (!permissions.length) throw new Error("Choose at least one permission.");
      const made = name.input.value.trim();
      await api("POST", "groups", { password, name: made, permissions });
      say(`The group ${made} is created.`);
      go(`groups/${enc(made)}`);
    },
  });
}

async function groupPage(name) {
  const [group, ref, people] = await Promise.all([api("GET", `groups/${enc(name)}`), api("GET", "roles"), api("GET", "members")]);
  const again = () => go(`groups/${enc(name)}`);
  const words = wordsOf(ref);
  const known = new Map(ref.permissions.map((p) => [p.id, p]));
  const inside = group.members.some((m) => m.name === me());
  const held = new Set(group.permissions);
  const original = [...group.permissions].filter((id) => known.get(id)?.group).sort();

  const memberRows = group.members.map((m) =>
    row(
      el("a", { href: `#/members/${enc(m.name)}` }, named(m)),
      METHOD[m.method] ?? m.method,
      m.disabled ? badge("bad", "Disabled") : badge("good", "Enabled"),
      actions(
        group.built_in
          ? iconButton("chevron", `Open ${m.name}`, () => go(`members/${enc(m.name)}`))
          : act("close", `Take ${m.name} out of ${group.name}`, () => takeOut(group.name, m, again), m.name === me() ? "Another admin has to change your groups." : null),
      ),
    ),
  );
  const members = panel(
    "Members",
    { tools: group.built_in ? null : el("button", { type: "button", class: "main", onclick: () => addTo(group, people.members, again) }, "Add members") },
    group.members.length ? table(["Name", "Sign-in", "Status", { label: "Actions", sr: true }], memberRows, "Members of the group") : empty("No members", ""),
  );

  // The matrix: areas against what may be done. Each cell is one permission.
  const mark = el("span", { role: "status" });
  const save = el("button", { type: "button", class: "main", disabled: true }, "Save");
  const locked = group.built_in || inside;
  const currentIds = () => [...held].filter((id) => known.get(id)?.group).sort();
  const dirty = () => JSON.stringify(currentIds()) !== JSON.stringify(original);
  const refresh = () => {
    mark.replaceChildren(dirty() ? badge("warn", "Unsaved changes") : "");
    save.disabled = !dirty() || locked;
  };
  const cell = (area, action, id) => {
    if (!id) return el("td", { "data-label": action }, el("span", { class: "soft", "aria-hidden": "true" }, "-"), el("span", { class: "visually-hidden" }, "Not available"));
    const p = known.get(id);
    const fixed = locked || !p.group;
    const box = el("input", {
      type: "checkbox",
      id: `cell-${area}-${action}`,
      checked: id === "read" || held.has(id),
      disabled: fixed,
      onchange: () => (box.checked ? held.add(id) : held.delete(id), refresh()),
    });
    const why = id === "read" ? "Always on" : !p.group ? "Admin only" : null;
    return el(
      "td",
      { "data-label": action },
      el("div", { class: "checks one" }, el("label", { for: box.id, title: p.summary }, box, el("span", {}, p.label, el("span", { class: "visually-hidden" }, `. ${p.summary}`), why ? el("small", {}, why) : null))),
    );
  };
  const matrix = el(
    "div",
    { class: "scroll m-matrix", tabindex: 0, role: "region", "aria-label": "Permissions of the group" },
    el(
      "table",
      {},
      el("thead", {}, el("tr", {}, ["Area", ...ref.actions].map((t) => el("th", { scope: "col" }, t[0].toUpperCase() + t.slice(1))))),
      el("tbody", {}, ref.matrix.map((area) => el("tr", {}, el("th", { scope: "row" }, area.label), ref.actions.map((a) => cell(area.id, a, area.cells[a]))))),
    ),
  );
  save.addEventListener("click", () => {
    const next = currentIds();
    if (!next.length) return say("A group needs at least one permission. Remove the group instead.");
    const adds = next.filter((id) => !original.includes(id));
    const drops = original.filter((id) => !next.includes(id));
    confirmDialog({
      title: `Permissions of ${group.name}`,
      effects: [adds.length ? `Gives: ${words(adds).join(", ")}.` : null, drops.length ? `Takes away: ${words(drops).join(", ")}.` : null, `The sessions of its ${plural(group.members.length, "member")} end, so the new permissions count at once.`].filter(Boolean),
      label: "Save permissions",
      password: true,
      work: async (_form, password) => {
        await api("POST", `groups/${enc(group.name)}/change`, { password, permissions: next });
        release();
        say(`The permissions of ${group.name} are saved.`);
        again();
      },
    });
  });
  refresh();
  const permissions = panel(
    "Permissions",
    {
      tools: [
        group.built_in ? tag("Fixed") : inside ? tag("You are in this group") : null,
        mark,
        info("permissions", "Reading comes with every account. The power over members stays with the role admin."),
        locked ? null : save,
      ],
    },
    matrix,
  );
  const release = guardLeave(location.hash, () => matrix.isConnected && dirty() && !locked);

  const tools = group.built_in ? null : act("trash", `Remove the group ${group.name}`, () => removeGroup(group.name, () => (release(), go("groups"))), group.members.length ? "Take the members out first." : null, "danger");
  return [back("groups", "Groups"), head(group.name, group.built_in ? "Built-in role" : "Own group", tools), members, permissions];
}

function takeOut(group, m, again) {
  confirmDialog({
    title: `Take ${m.name} out of ${group}`,
    effects: [`${m.name} loses what ${group} gives.`, "Its sessions and access tokens end, so it signs in again."],
    label: "Take out",
    password: true,
    work: async (_form, password) => {
      await api("POST", `groups/${enc(group)}/members/remove`, { password, names: [m.name] });
      say(`${m.name} is out of ${group}.`);
      again();
    },
  });
}

function addTo(group, all, again) {
  const free = all.filter((m) => m.method === "password" && !m.groups.includes(group.name) && m.name !== me());
  if (!free.length) return say("Every other local member is in this group already.");
  const find = field("m-pick-find", "Filter", el("input", { type: "search", autocomplete: "off", maxlength: 80 }));
  const list = checks("Members to add", "member", free.map((m) => ({ value: m.name, label: m.name, text: m.display || null })), [], "Up to 50 at a time. Identities of the sign-in provider get their groups from the provider.");
  find.input.addEventListener("input", () => {
    const q = find.input.value.trim().toLowerCase();
    for (const label of list.querySelectorAll("label")) label.hidden = Boolean(q) && !label.textContent.toLowerCase().includes(q);
  });
  confirmDialog({
    title: `Add members to ${group.name}`,
    effects: [`They get what ${group.name} gives. Their sessions and access tokens end.`],
    fields: [find, list],
    label: "Add members",
    password: true,
    work: async (form, password) => {
      const names = picked(form, "member");
      if (!names.length) throw new Error("Choose at least one member.");
      await api("POST", `groups/${enc(group.name)}/members/add`, { password, names });
      say(`${plural(names.length, "member")} added to ${group.name}.`);
      again();
    },
  });
}

function removeGroup(name, after) {
  confirmDialog({
    title: `Remove ${name}`,
    text: `The group ${name} is removed for good.`,
    effects: ["Its entries in the audit log stay."],
    label: "Remove group",
    kind: "danger",
    password: true,
    work: async (_form, password) => {
      await api("POST", `groups/${enc(name)}/remove`, { password });
      say(`The group ${name} is removed.`);
      after();
    },
  });
}

// Roles and permissions: the reference, from the data that the server uses.

export async function roles() {
  const ref = await api("GET", "roles");
  const words = wordsOf(ref);
  const roleRows = ref.roles.map((role) => row(el("strong", {}, role.name), role.summary, tags(words(role.permissions), "")));
  const mark = (yes) => (yes ? el("td", { class: "m-yes" }, icon("check"), el("span", { class: "visually-hidden" }, "Allowed")) : el("td", { class: "soft" }, el("span", { "aria-hidden": "true" }, "-"), el("span", { class: "visually-hidden" }, "Not allowed")));
  const against = ref.permissions.map((p) => row(el("span", {}, el("strong", {}, p.label), el("small", { class: "block soft" }, p.summary)), ...ref.roles.map((r) => mark(r.permissions.includes(p.id))), p.group ? "Yes" : p.id === "read" ? "Always on" : "No, admin only"));
  const areaRows = ref.matrix.map((area) => row(area.label, ...ref.actions.map((a) => (area.cells[a] ? words([area.cells[a]]).join("") : el("span", { class: "soft" }, "-")))));
  const cap = (t) => t[0].toUpperCase() + t.slice(1);
  return [
    head("Roles and permissions", `${plural(ref.roles.length, "role")} and ${plural(ref.permissions.length, "permission")}. Reading comes with every account.`),
    panel("Roles", {}, table(["Role", "Summary", "Allows"], roleRows, "Roles")),
    panel("Role against permission", {}, table(["Permission", ...ref.roles.map((r) => r.name), "Group can hold it"], against, "Roles and permissions")),
    panel("Areas and actions", {}, table(["Area", ...ref.actions.map(cap)], areaRows, "Areas and actions")),
  ];
}
