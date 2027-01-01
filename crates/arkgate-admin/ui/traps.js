// The Traps tab of the Rules page: what no client of the application uses,
// the decoy files and the lures of the policy, and the face that every
// refusal gets. A change writes the `traps` or the `answers` block of the
// draft, and nothing reaches a proxy before the draft is proposed and
// approved.
import { el } from "/app.js";
import { spark } from "/charts.js";
import { draftWork } from "/draft-work.js";
import { confirmDialog, empty, facts, field, head, icon, iconButton, mono, notice, numbers, plural, segments, state } from "/parts.js";
import { openEvents } from "/traffic.js";
import { answersOf, answersSet, setAnswers, setTraps, trapCount, trapsOf } from "/rule-order.js";

const HELP = "A trap is a place, a name or a value that no client of your application uses. Whoever touches one is looking for what is not theirs. Traps run before every other rule.";
const PATH = /^\/[\x21-\x7e]{1,511}$/;
const pathProblem = (value) => {
  if (!PATH.test(value)) return "A path starts with / and is up to 512 characters without a space.";
  if (/[?#%;\\]/.test(value)) return "Write the path as it reads after decoding: without ? # % ; and \\.";
  if (value.includes("//") || value.split("/").some((part) => part === "." || part === "..")) return "A path has no empty part and no . or .. part.";
  return "";
};
const named = (pattern, words) => (value) => (pattern.test(value) ? "" : words);
const canaryProblem = (value) => (/^[A-Za-z0-9._~-]{16,128}$/.test(value) && new Set(value).size >= 6 ? "" : "16 to 128 letters, digits, . _ ~ and -, with at least 6 different ones.");
const lurePath = (value) => pathProblem(value) || (/^[A-Za-z0-9/_.-]{4,128}$/.test(value) && value.endsWith("/") ? "" : "4 to 128 letters, digits, / _ . and -, with / at the end. The proxy puts a word behind it.");
const token = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}$/;
const DURATION = /^\d+(ms|s)$/;

// Each group of the list: the kinds of the block that it shows, the reason
// that its traps give, and how one more is asked for.
const GROUPS = [
  { key: "path", label: "Paths", reason: "TRAP_PATH", one: "path", about: "Places that nothing of the site links to.", placeholder: "/backup.zip", check: pathProblem, under: true, most: 256 },
  { key: "parameter", label: "Query parameters", reason: "TRAP_PARAMETER", one: "parameter", about: "Names in the query that the application never reads, on any path.", placeholder: "debug", check: named(/^[A-Za-z0-9_.\-[\]]{1,64}$/, "1 to 64 letters, digits, _ . - [ and ]."), most: 64 },
  { key: "header", label: "Request headers", reason: "TRAP_HEADER", one: "header", about: "Headers that no browser and no client of the application sends.", placeholder: "X-Debug-Token", check: named(token, "A header name of up to 64 characters, such as X-Debug-Token."), most: 32 },
  { key: "cookie", label: "Cookies", reason: "TRAP_COOKIE", one: "cookie", about: "Cookies that the application never sets.", placeholder: "admin_session", check: named(/^[A-Za-z0-9_.-]{1,64}$/, "1 to 64 letters, digits, _ . and -."), most: 32 },
  { key: "credential", label: "Canary credentials", reason: "TRAP_CREDENTIAL", one: "canary", about: "Values that exist only where you planted them, such as a decoy file. Found anywhere in a request, from any address.", placeholder: "", check: canaryProblem, random: true, most: 64 },
];
const LURES = { header: ["Header", "In a header of every answer"], html: ["Page", "In a comment behind every page"], robots: ["robots.txt", "As a Disallow line behind robots.txt"] };

/** A key that opens nothing: 27 characters that no client was ever given. */
function randomCanary() {
  const letters = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
  const bytes = crypto.getRandomValues(new Uint8Array(24));
  // 256 is not a multiple of the 56 letters, so a byte above 223 is drawn again.
  const out = [];
  for (let i = 0; out.length < 24; i = (i + 1) % bytes.length) {
    if (i === 0 && out.length) crypto.getRandomValues(bytes);
    if (bytes[i] < 224) out.push(letters[bytes[i] % 56]);
  }
  return `key-${out.join("")}`;
}

/**
 * `policy` is the active policy, `courseOf(reason)` the requests of the last
 * day with a reason, `day` whether there is such a course, `tabs` the bar that
 * leads back to the rules.
 */
export async function traps({ policy, editor, day, courseOf, tabs }) {
  const active = policy.version;
  const work = draftWork({ active, editor, paint: () => paint(), settled: () => paintHead() });
  const { here, live, warnings, barHolder, notify, change, attempt } = work;
  const holder = el("div", { class: "rule-groups trap-groups" });
  const top = el("div", { class: "rules-top traps-top" });
  const faceHolder = el("div");
  const headHolder = el("div");
  const panel = el("section", { class: `panel rules-panel traps-panel${editor ? "" : " viewing"}` });

  const read = () => trapsOf(here.sc);
  // One change of the block: `edit` changes what was read, and the text is
  // written from that.
  const write = (edit, words) =>
    attempt(change((text) => {
      const now = read();
      edit(now);
      return setTraps(text, now);
    }).then(() => notify(words)));
  const writeFace = (face, words) => attempt(change((text) => setAnswers(text, face)).then(() => notify(words)));

  const course = (reason, shadow) => {
    const values = courseOf(reason);
    const total = values.reduce((sum, value) => sum + value, 0);
    return el(
      "span",
      { class: "course rule-course", "data-mark": shadow ? "shadow" : "block" },
      day && total ? spark(values) : el("span", { class: "no-course", "aria-hidden": "true" }),
      el("button", { type: "button", class: "plain", "aria-label": `${numbers.format(total)} requests of the last 24 hours with the reason ${reason}. Show them`, onclick: () => openEvents("reason", reason), disabled: !total }, numbers.format(total)),
    );
  };
  const remove = (label, edit) => (editor ? el("span", { class: "rule-actions" }, iconButton("trash", `Remove ${label}`, () => write(edit, `${label} is removed in your draft.`))) : null);
  const groupNode = (key, label, about, reason, shadow, count, add, rows) =>
    el(
      "section",
      { class: `rule-group trap-group${count ? "" : " idle"}`, "data-trap": key },
      el("div", { class: "rule-group-head trap-head" }, el("h2", {}, label), el("span", { class: "soft" }, about), count ? course(reason, shadow) : null, add),
      el("ul", { class: "rule-list", "aria-label": label }, rows),
    );

  // The dialogs.
  const addName = (group) => {
    const now = read();
    const input = el("input", { maxlength: group.key === "path" ? 512 : 128, autocomplete: "off", spellcheck: false, required: true, placeholder: group.placeholder, class: "mono" });
    const taken = (value) => (group.key === "path" ? [...now.path, ...now.prefix] : now[group.key]).some((one) => one.toLowerCase() === value.toLowerCase());
    const one = field(`trap-${group.key}`, group.one === "canary" ? "Canary" : `The ${group.one}`, input, { hint: group.about, check: (value) => group.check(value.trim()) || (taken(value.trim()) ? "This one is a trap already." : "") });
    const under = group.under ? el("input", { type: "checkbox", id: "trap-under" }) : null;
    const make = group.random ? el("button", { type: "button", onclick: () => ((input.value = randomCanary()), one.validate(), input.focus()) }, icon("rotate"), "Make a random one") : null;
    confirmDialog({
      title: group.one === "canary" ? "New canary credential" : `New trap ${group.one}`,
      text: group.random ? "Put the value where only somebody who searches finds it, such as a decoy file. Never give it to a client." : "Make sure that no page, client or monitoring check of yours uses it.",
      fields: [one, make && el("div", { class: "row" }, make), under && el("label", { class: "checks one", for: "trap-under" }, under, el("span", {}, "Also everything under this path"))],
      label: "Add",
      work: () => {
        const value = input.value.trim();
        const kind = under?.checked ? "prefix" : group.key;
        return write((block) => block[kind].push(value), `The ${group.one} is a trap in your draft.`);
      },
    });
  };
  const editDecoy = (at) => {
    const now = read();
    const was = at === null ? null : now.decoys[at];
    const path = el("input", { maxlength: 512, autocomplete: "off", spellcheck: false, required: true, placeholder: "/.env.production", class: "mono", value: was?.path ?? "" });
    const body = el("textarea", { rows: 6, maxlength: 4096, spellcheck: false, required: true, class: "mono", placeholder: "API_KEY=..." }, was?.body ?? "");
    const status = el("input", { type: "number", min: 200, max: 599, value: was?.status ?? 200, required: true });
    const type = el("input", { maxlength: 96, autocomplete: "off", spellcheck: false, value: was?.type ?? "text/plain", required: true, class: "mono" });
    confirmDialog({
      title: was ? `Decoy ${was.path}` : "New decoy",
      text: "A decoy answers its path with a file that you write here. Put nothing in it that is true. A canary credential in it marks whoever tries it later.",
      wide: true,
      fields: [
        field("decoy-path", "Path", path, { check: (value) => pathProblem(value.trim()) || (now.decoys.some((one, index) => index !== at && one.path.toLowerCase() === value.trim().toLowerCase()) ? "This path is a decoy already." : "") }),
        field("decoy-body", "What it answers", body, { bound: "1 to 4096 bytes", check: (value) => (new TextEncoder().encode(value).length > 4096 ? "At most 4096 bytes." : "") }),
        el("div", { class: "pair" }, field("decoy-status", "Status", status, { bound: "200 to 599" }), field("decoy-type", "Media type", type, { check: named(/^[A-Za-z0-9!#$&^_.+-]+\/[A-Za-z0-9!#$&^_.+-]+(; ?[A-Za-z0-9!#$&^_.+-]+=[A-Za-z0-9!#$&^_.+-]+)?$/, "A media type such as application/json.") })),
      ],
      label: was ? "Save" : "Add",
      work: () => {
        const made = { path: path.value.trim(), status: Number(status.value) === 200 ? null : Number(status.value), type: type.value.trim() === "text/plain" ? null : type.value.trim(), body: body.value };
        return write((block) => (was ? block.decoys.splice(at, 1, made) : block.decoys.push(made)), `Decoy ${made.path} is ${was ? "changed" : "set"} in your draft.`);
      },
    });
  };
  const addLure = () => {
    const now = read();
    const kind = el("select", {}, Object.entries(LURES).map(([key, [label, where]]) => el("option", { value: key }, `${label}: ${where.toLowerCase()}`)));
    const path = el("input", { maxlength: 128, autocomplete: "off", spellcheck: false, required: true, placeholder: "/debug/session/", class: "mono" });
    const name = el("input", { maxlength: 64, autocomplete: "off", spellcheck: false, placeholder: "X-Debug-Endpoint", class: "mono" });
    const text = el("input", { maxlength: 200, autocomplete: "off", placeholder: "internal diagnostics:" });
    const nameField = field("lure-name", "Name of the header", name, { check: (value) => (kind.value !== "header" ? "" : token.test(value.trim()) ? (now.lures.some((one) => one.name?.toLowerCase() === value.trim().toLowerCase()) ? "Another lure has this header." : "") : "A header name such as X-Debug-Endpoint.") });
    const textField = field("lure-text", "Words before the path", text, { hint: "As a developer would have left them in a comment", check: (value) => (/^[\x20-\x7e]*$/.test(value) && !/[<>]|--/.test(value) ? "" : "Printable characters without < > and --.") });
    const show = () => ((nameField.hidden = kind.value !== "header"), (textField.hidden = kind.value !== "html"));
    kind.addEventListener("change", show);
    show();
    confirmDialog({
      title: "New lure",
      text: "A lure is a path that the proxy plants where no person looks. Whoever asks for it has read what a person does not see, and followed it.",
      fields: [
        field("lure-kind", "Where it is planted", kind),
        field("lure-path", "Path", path, { hint: "Everything under it is a trap", check: (value) => lurePath(value.trim()) || (now.lures.some((one) => one.path.toLowerCase() === value.trim().toLowerCase()) ? "Another lure has this path." : "") }),
        nameField,
        textField,
      ],
      label: "Add",
      work: () => {
        const made = { kind: kind.value, path: path.value.trim(), name: kind.value === "header" ? name.value.trim() : null, text: kind.value === "html" ? text.value.trim() || null : null };
        return write((block) => block.lures.push(made), `The lure ${made.path} is set in your draft.`);
      },
    });
  };
  const editStatus = (now) => {
    const input = el("input", { type: "number", min: 400, max: 599, required: true, value: now.status ?? 404 });
    confirmDialog({
      title: "What a trap answers",
      text: "A path that is a trap should look like a path that is not there.",
      fields: field("trap-status", "Status", input, { bound: "400 to 599" }),
      label: "Save",
      work: () => write((block) => (block.status = Number(input.value) === 404 ? null : Number(input.value)), `Traps answer ${input.value} in your draft.`),
    });
  };
  const editFace = () => {
    const was = answersOf(here.sc);
    const status = el("input", { type: "number", min: 400, max: 599, value: was.status ?? "", placeholder: "Each refusal keeps its own" });
    const keep = el("input", { maxlength: 100, autocomplete: "off", value: was.keep.join(" "), placeholder: "401 429", class: "mono" });
    const body = el("textarea", { rows: 4, maxlength: 4096, spellcheck: false, class: "mono", placeholder: '{"error":"not found"}' }, was.body ?? "");
    const type = el("input", { maxlength: 96, autocomplete: "off", spellcheck: false, value: was.type ?? "", placeholder: "application/json", class: "mono" });
    const headers = el("textarea", { rows: 3, maxlength: 2400, spellcheck: false, class: "mono", placeholder: "Cache-Control: no-store" }, was.headers.map(([name, value]) => `${name}: ${value}`).join("\n"));
    const delay = el("input", { maxlength: 8, autocomplete: "off", value: was.delay ?? "", placeholder: "40ms", class: "mono" });
    const jitter = el("input", { maxlength: 8, autocomplete: "off", value: was.jitter ?? "", placeholder: "60ms", class: "mono" });
    const statuses = (value) => value.trim().split(/[\s,]+/).filter(Boolean);
    const lines = (value) => value.split("\n").map((line) => line.trim()).filter(Boolean);
    const short = (value) => (!value.trim() || (DURATION.test(value.trim()) && (value.trim().endsWith("ms") ? Number.parseInt(value, 10) <= 2000 : Number.parseInt(value, 10) <= 2)) ? "" : "A time such as 40ms, at most 2s.");
    confirmDialog({
      title: "Face of refusals",
      text: "Every refusal of the proxy gets this face, so that an answer does not say which protection refused. The Events page still says it.",
      wide: true,
      fields: [
        el("div", { class: "pair" }, field("face-status", "Status of every refusal", status, { bound: "400 to 599, or empty" }), field("face-keep", "Statuses that stay", keep, { hint: "For clients that must tell them apart, such as 401 and 429", check: (value) => (statuses(value).every((one) => /^[45]\d\d$/.test(one)) && statuses(value).length <= 16 ? (statuses(value).length && !status.value ? "Needs a status of every refusal." : "") : "Up to 16 statuses from 400 to 599, with spaces between them.") })),
        field("face-body", "Body", body, { hint: "What your application answers for the same status", bound: "up to 4096 bytes" }),
        field("face-type", "Media type of the body", type, { check: (value) => (value.trim() && !body.value ? "Needs a body." : "") }),
        field("face-headers", "Headers", headers, { hint: "One on a line, as Name: value", bound: "up to 8", check: (value) => (lines(value).length <= 8 && lines(value).every((line) => /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}:\s*[\x21-\x7e]([\x20-\x7e]{0,254}[\x21-\x7e])?$/.test(line)) ? "" : "Up to 8 lines such as Cache-Control: no-store.") }),
        el("div", { class: "pair" }, field("face-delay", "Hold every refusal for", delay, { hint: "Near the time of an answer of your application", check: short }), field("face-jitter", "And up to this much more", jitter, { hint: "A random time for each refusal", check: short })),
      ],
      label: "Save",
      work: () => {
        const face = {
          status: status.value ? Number(status.value) : null,
          keep: statuses(keep.value).map(Number),
          body: body.value || null,
          type: type.value.trim() || null,
          headers: lines(headers.value).map((line) => [line.slice(0, line.indexOf(":")).trim(), line.slice(line.indexOf(":") + 1).trim()]),
          delay: delay.value.trim() || null,
          jitter: jitter.value.trim() || null,
        };
        return writeFace(face, answersSet(face) ? "The face of refusals is set in your draft." : "Refusals have no face in your draft.");
      },
    });
  };

  // The page.
  const sentence = () => {
    if (!here.sc) return "";
    const now = read();
    const count = trapCount(now);
    if (!count) return "No trap is set.";
    const names = count - now.decoys.length - now.lures.length;
    const words = [names && plural(names, "trap"), now.decoys.length && plural(now.decoys.length, "decoy"), now.lures.length && plural(now.lures.length, "lure")].filter(Boolean);
    return `${words.join(", ")}. ${now.shadow ? "They only record." : `A request that touches one gets ${now.status ?? 404}.`}`;
  };
  const paintHead = () => headHolder.replaceChildren(head("Rules", sentence()));
  const paintFace = () => {
    const face = answersOf(here.sc);
    const set = answersSet(face);
    const held = face.delay || face.jitter ? `${face.delay ?? "0ms"}${face.jitter ? `, and up to ${face.jitter} more` : ""}` : null;
    const tools = editor
      ? el("span", { class: "row tight" }, iconButton("edit", set ? "Change the face of refusals" : "Set a face for refusals", editFace), set ? iconButton("trash", "Remove the face of refusals", () => writeFace(answersOf({ top: [] }), "Refusals have no face in your draft.")) : null)
      : null;
    faceHolder.replaceChildren(
      el(
        "section",
        { class: "panel face-panel", "data-face": set ? "set" : "none" },
        el("div", { class: "panel-head" }, el("h2", {}, "Face of refusals"), tools),
        el(
          "div",
          { class: "panel-body" },
          face.odd ? notice("warn", "The answers block has a part that this page does not show. Open the text to read it.") : null,
          set
            ? facts([
                ["Status", face.status ? `${face.status} for every refusal${face.keep.length ? `, but ${face.keep.join(", ")} ${face.keep.length === 1 ? "stays" : "stay"}` : ""}` : "Each refusal keeps its own"],
                ["Body", face.body ? el("span", { class: "face-body mono" }, face.body.length > 160 ? `${face.body.slice(0, 157)}...` : face.body) : "Empty"],
                ["Media type", face.body ? mono(face.type ?? "none") : null],
                ["Headers", face.headers.length ? el("span", { class: "face-headers" }, face.headers.map(([name, value]) => el("span", { class: "mono" }, `${name}: ${value}`))) : null],
                ["Held for", held],
              ])
            : el("p", { class: "soft face-none" }, "Each refusal has the status of what refused it, an empty body, and is sent at once. A client that probes reads from that which protection it tripped. A face gives every refusal one status, one body and a short hold."),
        ),
      ),
    );
  };
  const paint = () => {
    if (!here.sc) return;
    const now = read();
    const out = [];
    if (now.many) out.push(notice("warn", "The text has more than one traps block. This page shows the first."));
    if (now.odd) out.push(notice("warn", "The traps block has a part that this page does not show, such as a line that is switched off. Open the text to change the block."));
    const count = trapCount(now);
    top.replaceChildren(
      ...(count
        ? [
            editor ? segments("What a trap does", [["enforce", "Refuse"], ["shadow", "Record only"]], now.shadow ? "shadow" : "enforce", (value) => write((block) => (block.shadow = value === "shadow"), value === "shadow" ? "Traps only record in your draft." : "Traps refuse in your draft.")) : state(now.shadow ? "shadow" : "bad", now.shadow ? "Records only" : "Refuses"),
            now.shadow ? null : editor ? el("button", { type: "button", class: "plain trap-status", onclick: () => editStatus(now) }, `Answers ${now.status ?? 404}`) : el("span", { class: "soft" }, `Answers ${now.status ?? 404}`),
          ]
        : []),
    );
    for (const group of GROUPS) {
      const values = group.key === "path" ? [...now.path.map((value) => ["path", value]), ...now.prefix.map((value) => ["prefix", value])] : now[group.key].map((value) => [group.key, value]);
      const rows = values.map(([kind, value]) =>
        el(
          "li",
          { class: "rule-row trap-row", "data-kind": kind },
          el("span", { class: "rule-body" }, el("strong", { class: "rule-name mono" }, value), kind === "prefix" ? el("span", { class: "rule-when" }, "And everything under it") : null),
          remove(`the ${group.one} ${value}`, (block) => block[kind].splice(block[kind].indexOf(value), 1)),
        ),
      );
      const add = editor ? Object.assign(iconButton("plus", group.one === "canary" ? "Add a canary credential" : `Add a trap ${group.one}`, () => addName(group)), { disabled: values.length >= group.most }) : null;
      out.push(groupNode(group.key, group.label, group.about, group.reason, now.shadow, values.length, add, rows));
    }
    const decoys = now.decoys.map((one, at) =>
      el(
        "li",
        { class: "rule-row trap-row decoy-row", "data-kind": "decoy" },
        el("span", { class: "rule-body" }, el("strong", { class: "rule-name mono" }, one.path), el("span", { class: "rule-when mono" }, one.body)),
        el("span", { class: "rule-kind" }, state("warn", `Answers ${one.status ?? 200}`)),
        editor ? el("span", { class: "rule-actions" }, iconButton("edit", `Change decoy ${one.path}`, () => editDecoy(at)), iconButton("trash", `Remove decoy ${one.path}`, () => write((block) => block.decoys.splice(at, 1), `Decoy ${one.path} is removed in your draft.`))) : null,
      ),
    );
    out.push(groupNode("decoy", "Decoys", "Paths that answer with a file that you wrote.", "TRAP_DECOY", now.shadow, decoys.length, editor ? Object.assign(iconButton("plus", "Add a decoy", () => editDecoy(null)), { disabled: decoys.length >= 16 }) : null, decoys));
    const lures = now.lures.map((one, at) =>
      el(
        "li",
        { class: "rule-row trap-row lure-row", "data-kind": "lure" },
        el("span", { class: "rule-body" }, el("strong", { class: "rule-name mono" }, one.path), el("span", { class: "rule-when" }, one.kind === "header" ? `In the header ${one.name ?? ""} of every answer` : one.kind === "html" ? `In a comment behind every page: ${one.text ?? "internal diagnostics:"}` : (LURES[one.kind]?.[1] ?? one.kind))),
        el("span", { class: "rule-kind" }, state("", LURES[one.kind]?.[0] ?? one.kind)),
        remove(`the lure ${one.path}`, (block) => block.lures.splice(at, 1)),
      ),
    );
    out.push(groupNode("lure", "Lures", "Paths that the proxy plants where no person looks. Whoever follows one is caught.", "TRAP_LURE", now.shadow, lures.length, editor ? Object.assign(iconButton("plus", "Add a lure", addLure), { disabled: lures.length >= 8 }) : null, lures));
    if (!count && !editor) out.splice(0, out.length, empty("No trap is set", "A person who may propose changes can add traps here."));
    holder.replaceChildren(...out);
    paintFace();
    paintHead();
    work.paintBar();
  };

  if (here.broken) {
    paintHead();
    return [headHolder, tabs, notice("bad", `The text of the policy cannot be read as a list: ${here.broken}. Open the text to repair it.`), el("a", { class: "button", href: editor ? "#/policy/edit" : "#/policy?tab=text" }, "Open the text")];
  }
  panel.append(top, el("p", { class: "rules-help soft" }, icon("info"), HELP), holder);
  paint();
  return [headHolder, tabs, barHolder, warnings, panel, faceHolder, live];
}
