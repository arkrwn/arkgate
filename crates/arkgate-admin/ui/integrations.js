// The Integrations page: where Arkgate sends what happens (destinations) and
// what it sends (alerts, event kinds, the audit stream). Text from the server
// only ever reaches the page as text nodes.
import { api, el, may, say } from "/app.js";
import { confirmDialog, empty, facts, failure, field, head, icon, iconButton, info, modal, mono, numbers, plural, row, state, tabBar, table, toast, when } from "/parts.js";
import { ACTIONS_HEAD, KINDS, alerts, confirmed, hashQuestion, listing, once } from "/views.js";

const PARTS = [["destinations", "Destinations"], ["sent", "What is sent"]];
const TYPES = { webhook: "Webhook", slack: "Chat message", collector: "Collector", syslog: "Syslog" };
const TYPE_HELP = {
  webhook: "A signed message to a receiver that you run.",
  slack: "A text in a chat channel, through the incoming address of the channel.",
  collector: "JSON lines to the address of a SIEM or log collector, with one header that you name.",
  syslog: "Lines of RFC 5424 to a syslog receiver. Declared in the process file.",
};
// The body that a service reads, by kind. The first one of a kind is the one that a destination has without a choice.
// `at` is an example of the address, `header` the name that the service asks for and `value` the form of its value.
const FORMATS = {
  slack: [
    ["slack", "Slack, Mattermost, Rocket.Chat, Google Chat", { at: "https://hooks.slack.com/services/...", help: "The incoming webhook of the channel. The message is one text." }],
    ["discord", "Discord", { at: "https://discord.com/api/webhooks/...", help: "The webhook of the channel. No mention in a message notifies anyone." }],
    ["teams", "Microsoft Teams", { at: "https://...", help: "The address of a workflow that posts to a channel when a webhook request is received. The message is a card." }],
    ["telegram", "Telegram", { at: "https://api.telegram.org/bot<token>/sendMessage", help: "The sendMessage address of your bot, with its token in it, and the chat that the bot may write to.", chat: true }],
  ],
  collector: [
    ["json-lines", "JSON lines", { at: "https://", header: "Authorization", help: "One JSON object for each line, for a collector that reads lines." }],
    ["json-array", "JSON array", { at: "https://", header: "Authorization", help: "One JSON array of the objects, for a collector that reads an array." }],
    ["splunk-hec", "Splunk HEC", { at: "https://splunk.example:8088/services/collector/event", header: "Authorization", value: "Splunk <token>", help: "The event endpoint of the HTTP Event Collector. The source type is arkgate:event." }],
    ["elastic-bulk", "Elasticsearch, OpenSearch", { at: "https://search.example:9200/arkgate/_bulk", header: "Authorization", value: "ApiKey <key>", help: "The _bulk endpoint of an index or a data stream. Each event is created with @timestamp." }],
    ["datadog", "Datadog", { at: "https://http-intake.logs.datadoghq.com/api/v2/logs", header: "DD-API-KEY", value: "<API key>", help: "The logs intake of your Datadog site. The source and the service are arkgate." }],
    ["loki", "Grafana Loki", { at: "https://loki.example/loki/api/v1/push", header: "Authorization", value: "Bearer <token>", help: "The push endpoint. The stream has the labels job and service_name, both arkgate." }],
    ["new-relic", "New Relic", { at: "https://log-api.newrelic.com/log/v1", header: "Api-Key", value: "<license key>", help: "The Log API of your region. The log type is arkgate." }],
    ["pagerduty", "PagerDuty", { at: "https://events.pagerduty.com/v2/enqueue", key: "Routing key", help: "The Events API. An alert that fires opens an incident and its end resolves it. Choose Alerts and Proxies, not every kind." }],
    ["opsgenie", "Opsgenie", { at: "https://api.opsgenie.com/v2/alerts", header: "Authorization", value: "GenieKey <key>", help: "The Alert API. An alert that fires opens an alert and its end closes it. Choose Alerts and Proxies, not every kind." }],
  ],
};
const formatOf = (type, word) => FORMATS[type]?.find(([key]) => key === word) ?? FORMATS[type]?.[0];
const typeName = (one) => (one.format && FORMATS[one.type] && one.format !== FORMATS[one.type][0][0] ? `${TYPES[one.type]}, ${formatOf(one.type, one.format)[1]}` : TYPES[one.type]);
const SYSLOG_NOTE = "A syslog destination is declared in the process file of the admin server, so a web account cannot point the server at an address. Change the file and restart.";

/** The page. The hash query holds the part, the search, the filters and the sort. */
export async function integrations(_parts, question) {
  const query = new URLSearchParams(question ?? "");
  const part = PARTS.some(([key]) => key === query.get("part")) ? query.get("part") : "destinations";
  const nav = tabBar("Integrations area", PARTS.map(([key, label]) => ({ key, label, href: `#/integrations?part=${key}` })), part);
  const body = el("div", { class: "set-body" });
  const line = part === "destinations" ? "Each destination is a place that gets messages: a webhook, a chat, a collector or a syslog receiver. Add one here, then choose below what it gets." : "Alerts, the kinds of events, and the audit log stream. Each goes to the destinations that you choose.";
  const page = [head("Integrations", line), nav, body];
  try {
    body.append(await (part === "destinations" ? destinations() : sent()));
  } catch (error) {
    if (error.status === 401) return page;
    body.append(failure(error, () => location.reload()));
  }
  return page;
}

// Destinations: one list of everything that gets messages.

/** The actions of a row, always in view, as icons at the end of the row. */
const shownActions = (...buttons) => el("td", { class: "actions shown" }, el("span", { class: "icon-row" }, buttons));

const hostOf = (url) => {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
};

function lastWord(one) {
  if (one.type === "webhook") {
    const sent = one.deliveries?.[0];
    if (!one.enabled) return state("", "Off");
    if (!sent) return el("span", { class: "soft" }, "Nothing sent yet");
    if (!sent.error) return state("good", `Delivered, ${sent.status}`);
    return sent.waits ? state("warn", "Failed, sends again") : state("bad", sent.event === "webhook.test" ? "Test failed" : "Given up");
  }
  const s = one.state;
  if (!one.enabled) return state("", "Off");
  if (s.failure) return el("span", {}, state("bad", "Failing"), el("small", { class: "soft block fail-text" }, s.failure), s.ok ? el("small", { class: "soft block" }, "Worked ", when(s.ok)) : null);
  if (s.ok) return el("span", {}, state("good", "Worked"), " ", when(s.ok));
  return el("span", { class: "soft" }, "Nothing sent yet");
}

async function destinations() {
  let all = [];
  const load = async () => {
    const [hooks, others] = await Promise.all([api("GET", "webhooks"), api("GET", "destinations")]);
    all = [
      ...hooks.webhooks.map((hook) => ({ ...hook, type: "webhook", where: hostOf(hook.url), waiting: hook.waiting ?? 0, dropped: 0 })),
      ...others.destinations.map((d) => ({ ...d, type: d.kind, waiting: d.state.waiting, dropped: d.state.dropped })),
    ];
  };
  const refresh = async () => {
    try {
      await load();
      shown.paint();
    } catch (error) {
      if (error.status !== 401) shown.holder.replaceChildren(failure(error, refresh));
    }
  };
  await load();
  const kindBoxes = (current) =>
    el(
      "fieldset",
      { class: "checks" },
      el("legend", {}, "Tell about", info("these events", el("ul", { class: "effects" }, KINDS.map(([, label, hint]) => el("li", {}, `${label}: ${hint}`))))),
      KINDS.map(([kind, label]) => el("label", { for: `kind-${kind}` }, el("input", { type: "checkbox", id: `kind-${kind}`, "data-event": kind, checked: current ? current.includes(kind) : kind === "change" }), el("span", {}, label))),
    );
  /** The fields of a destination of any kind. `one` is none for a new one. */
  const fields = (one) => {
    const type = one?.type ?? "slack";
    const make = type === "webhook" ? "webhook" : "destination";
    const name = el("input", { "data-value": "name", required: true, value: one?.name ?? "", autocomplete: "off", spellcheck: "false", maxlength: 64 });
    const kind = el("select", { "data-value": "kind", disabled: Boolean(one), onchange: () => switchKind() }, ["slack", "collector", "webhook"].map((key) => el("option", { value: key, selected: key === type }, TYPES[key])));
    const url = el("input", { "data-value": "url", value: type === "webhook" ? (one?.url ?? "") : "", autocomplete: "off", spellcheck: "false", type: "url", maxlength: 2048, placeholder: "https://" });
    const format = el("select", { "data-value": "format", onchange: () => switchKind(true) });
    const formatNode = field("dest-format", "Service", format, { info: "The form of the message that the service at the address reads." });
    const chat = el("input", { "data-value": "channel", value: one?.channel ?? "", autocomplete: "off", spellcheck: "false", maxlength: 33, placeholder: "-1001234567890" });
    const chatNode = field("dest-channel", "Chat", chat, { bound: "A number, or @name of a public channel", info: "The chat that gets the message. The bot has to be a member of it.", check: (value) => (value && !/^(-?\d{1,20}|@[A-Za-z0-9_]{5,32})$/.test(value) ? "A number such as -1001234567890, or @name." : "") });
    const header = el("input", { "data-value": "header", value: one?.header ?? "", autocomplete: "off", spellcheck: "false", maxlength: 64, placeholder: "Authorization" });
    const secret = el("input", { "data-value": "value", value: "", type: "password", autocomplete: "off", spellcheck: "false", maxlength: 512, placeholder: one ? "Leave empty to keep it" : "" });
    const urlNode = field("dest-url", "Address", url, { bound: "Starts with https://", info: "For a chat, the address is the secret. It is shown once and never again. A redirect is not followed.", check: (value) => (value && !value.startsWith("https://") ? "The address starts with https://." : "") });
    const headerNode = field("dest-header", "Header name", header, { bound: "1 to 64 letters, digits and hyphens", info: "The collector gets this header on every request. Host, content and proxy headers are refused." });
    const secretNode = field("dest-value", "Header value", secret, { bound: "Up to 512 characters", info: "The token that the collector asks for. It is stored for sending and is never shown." });
    const on = one && el("label", { class: "checks one", for: "dest-on" }, el("input", { type: "checkbox", id: "dest-on", "data-enabled": true, checked: one.enabled }), el("span", {}, "Switched on"));
    // A new address or a new header name asks for the value again.
    const needValue = () => {
      if (!one || type !== "collector") return;
      // A format with the key in the body and one with a header do not share a value.
      const keyed = (word) => Boolean(formatOf("collector", word)[2].key);
      const changed = url.value.trim() !== "" || (!keyed(format.value) && header.value.trim() !== (one.header ?? "")) || keyed(format.value) !== keyed(one.format);
      secret.required = changed;
      valueNote.hidden = !changed;
    };
    const valueNote = el("p", { class: "fine", hidden: true }, "Enter the value again: the address or the header name changes, and the old value is not sent to a new place.");
    url.addEventListener("input", needValue);
    header.addEventListener("input", needValue);
    const switchKind = (chosen) => {
      const now = kind.value;
      // The services of the kind. A change of the kind starts at its first one.
      if (chosen !== true) format.replaceChildren(...(FORMATS[now] ?? []).map(([key, label]) => el("option", { value: key, selected: key === (now === type ? one?.format : undefined) }, label)));
      const preset = FORMATS[now] ? formatOf(now, format.value)[2] : {};
      // A stored header that is the one of its service follows a change of the service.
      if (chosen !== true && one && preset.header === header.value) header.dataset.preset = header.value;
      formatNode.hidden = !FORMATS[now];
      format.disabled = !FORMATS[now];
      chatNode.hidden = !preset.chat;
      chat.disabled = !preset.chat;
      chat.required = Boolean(preset.chat);
      const keyed = Boolean(preset.key);
      headerNode.hidden = now !== "collector" || keyed;
      header.disabled = now !== "collector" || keyed;
      header.required = now === "collector" && !keyed;
      secretNode.hidden = now !== "collector";
      secret.disabled = now !== "collector";
      secret.required = now === "collector" && !one;
      secretNode.querySelector("label").firstChild.textContent = preset.key ?? "Header value";
      // A preset fills what a person has not typed, and never a value.
      url.placeholder = preset.at ?? "https://";
      header.placeholder = preset.header ?? "Authorization";
      if (now === "collector" && !keyed && (chosen === true || !one) && (!header.value || header.dataset.preset === header.value)) {
        header.value = preset.header ?? "";
        header.dataset.preset = header.value;
      }
      secret.placeholder = one && !secret.required ? "Leave empty to keep it" : (preset.value ?? "");
      url.required = !one || type === "webhook";
      help.textContent = preset.help ?? TYPE_HELP[now];
      needValue();
    };
    const help = el("p", { class: "fine" }, TYPE_HELP[type]);
    const nodes = [one ? null : field("dest-kind", "Kind", kind), formatNode, help, field("dest-name", "Name", name, { bound: "1 to 64 characters" }), urlNode, chatNode, headerNode, secretNode, valueNote, kindBoxes(one?.events), on].filter(Boolean);
    switchKind();
    nodes.make = make;
    return nodes;
  };
  const payload = (values, type) => {
    const body = { password: values.password, name: values.name, events: values.events };
    if (values.url) body.url = values.url;
    if (FORMATS[type]) {
      const preset = formatOf(type, values.format);
      body.format = preset[0];
      if (preset[2].chat && values.channel) body.channel = values.channel;
      if (type === "collector") {
        if (values.header && !preset[2].key) body.header = values.header;
        if (values.value) body.value = values.value;
      }
    }
    return body;
  };
  const create = () => {
    const nodes = fields(null);
    confirmed("New destination", null, nodes, "Create destination", async (values) => {
      const type = values.kind;
      if (type === "webhook") {
        const { secret } = await api("POST", "webhooks", { password: values.password, name: values.name, url: values.url, events: values.events });
        say(`The webhook ${values.name} is created.`);
        await refresh();
        setTimeout(() => once(secret, "Secret of the webhook"), 0);
        return;
      }
      await api("POST", "destinations", { ...payload(values, type), kind: type });
      say(`The destination ${values.name} is created.`);
      await refresh();
    });
  };
  const change = (one) =>
    confirmed(`Change ${one.name}`, null, fields(one), "Save", async (values) => {
      if (one.type === "webhook") await api("POST", `webhooks/${one.id}/change`, { password: values.password, name: values.name, url: values.url, events: values.events, enabled: values.enabled });
      else await api("POST", `destinations/${one.id}/change`, { ...payload(values, one.type), enabled: values.enabled });
      say(`The destination ${one.name} is changed.`);
      await refresh();
    });
  const test = async (one) => {
    await api("POST", one.type === "webhook" ? `webhooks/${one.id}/test` : `destinations/${one.id}/test`, {});
    say("A test message is on its way.");
    setTimeout(() => shown.holder.isConnected && refresh(), 4000);
  };
  const remove = (one) =>
    confirmed(`Remove ${one.name}`, `${one.name} is removed and the messages that wait for it are dropped.`, null, "Remove", async ({ password }) => {
      await api("POST", one.type === "webhook" ? `webhooks/${one.id}/remove` : `destinations/${one.id}/remove`, { password });
      say(`The destination ${one.name} is removed.`);
      await refresh();
    }, "danger");
  const history = (one) =>
    modal({ title: `Last messages to ${one.name}`, wide: true }, table(["Time", "Event", "Answer", "#Tries"], one.deliveries.map((d) => row(when(d.time), mono(d.event), d.error ? `${d.status ? `${d.status}. ` : ""}${d.error}` : String(d.status), el("td", { class: "num" }, numbers.format(d.tries)))), `Last messages to ${one.name}`));
  const details = (one) =>
    modal({ title: one.name }, facts([
      ["Kind", TYPES[one.type]],
      ["Service", FORMATS[one.type] ? formatOf(one.type, one.format)[1] : null],
      ["Chat", one.channel ? mono(one.channel) : null],
      ["Goes to", mono(one.where)],
      ["Transport", one.transport ? `${one.transport}, ${one.form}` : null],
      ["Declared as", one.line ? el("code", {}, one.line) : null],
      ["Why not here", one.declared ? SYSLOG_NOTE : null],
      ["Last failure", one.state?.failure || "None"],
      ["Waiting", numbers.format(one.waiting)],
      ["Dropped", numbers.format(one.dropped)],
      ["Gets the audit log", one.stream ? "Yes" : "No"],
    ].filter(([, value]) => value !== null)));
  const shown = listing({
    path: "integrations", label: "destinations", keep: { part: "destinations" }, question: hashQuestion(),
    filters: [
      { key: "kind", label: "Kind", options: [["", "Any kind"], ...Object.entries(TYPES)] },
      { key: "state", label: "State", options: [["", "Any state"], ["on", "On"], ["off", "Off"], ["failing", "Failing"]] },
    ],
    sort: "name",
    items: () => all,
    test: (one, s, has) => has(one.name, one.where, typeName(one)) && (!s.kind || one.type === s.kind) && (!s.state || (s.state === "off" ? !one.enabled : s.state === "on" ? one.enabled : one.enabled && Boolean(one.state?.failure || one.deliveries?.[0]?.error))),
    by: (one, key) => (key === "waiting" ? one.waiting : key === "kind" ? TYPES[one.type] : one.name),
    columns: [{ key: "name", label: "Name" }, { key: "kind", label: "Kind" }, "Gets", "Last message", { key: "waiting", label: "Waiting", num: true }, ACTIONS_HEAD],
    rowOf: (one) =>
      row(
        el("span", {}, one.name, el("small", { class: "soft block mono" }, one.where)),
        typeName(one),
        [...KINDS.filter(([kind]) => one.events.includes(kind)).map(([, label]) => label), one.stream ? "Audit log" : null].filter(Boolean).join(", "),
        lastWord(one),
        el("td", { class: "num" }, one.waiting ? numbers.format(one.waiting) : ""),
        shownActions(
          ...(one.deliveries?.length ? [iconButton("clock", `Last messages to ${one.name}`, () => history(one))] : []),
          iconButton("info", `Details of ${one.name}`, () => details(one)),
          iconButton("send", `Send a test message to ${one.name}`, () => test(one)),
          ...(one.declared ? [] : [iconButton("edit", `Change ${one.name}`, () => change(one)), iconButton("trash", `Remove ${one.name}`, () => remove(one), "danger")]),
        ),
      ),
    caption: "Destinations",
    nothing: empty("No destination yet", "Add a webhook, a chat or a collector, and choose what it gets. A syslog receiver is declared in the process file.", el("button", { type: "button", class: "main", onclick: create }, icon("plus"), " New destination")),
    placeholder: "Search destinations",
  });
  shown.list.bar.append(el("button", { type: "button", class: "main", onclick: create }, icon("plus"), " New destination"), info("destinations", `Up to 16 destinations made here, and up to 4 syslog lines in the process file. ${SYSLOG_NOTE}`));
  return el("div", { class: "view" }, ...shown.nodes);
}

// What is sent: alerts, the kinds of events, the audit log stream.

async function sent() {
  const holder = el("div", { class: "set-wrap" });
  const mine = may("notify");
  const [alertNodes, data, hooks] = await Promise.all([alerts(), mine ? api("GET", "destinations") : { destinations: [], stream: [] }, mine ? api("GET", "webhooks") : { webhooks: [] }]);
  const people = [...hooks.webhooks.map((h) => ({ name: h.name, events: h.events, enabled: h.enabled })), ...data.destinations];
  const kinds = table(
    ["Kind of event", "What it is", "Goes to"],
    KINDS.map(([kind, label, hint]) => {
      const to = people.filter((d) => d.enabled && d.events.includes(kind)).map((d) => d.name);
      return row(label, hint, to.length ? to.join(", ") : el("span", { class: "soft" }, "No destination yet"));
    }),
    "Kinds of events and where they go",
  );
  const byId = new Map(data.destinations.map((d) => [d.id, d]));
  const chosen = data.stream.map((id) => byId.get(id)).filter(Boolean);
  const edit = () =>
    confirmDialog({
      title: "Audit log stream",
      text: "Every entry of the audit log goes to the destinations that you tick, in order, and again after a stop. A destination that was down for longer than the log keeps gets a counted gap.",
      label: "Save",
      password: true,
      fields: el("fieldset", { class: "checks" }, el("legend", {}, "Send every entry to"), data.destinations.length ? data.destinations.map((d, at) => el("label", { for: `stream-${at}` }, el("input", { type: "checkbox", id: `stream-${at}`, "data-stream": d.id, checked: data.stream.includes(d.id) }), el("span", {}, `${d.name}, ${TYPES[d.kind]}`))) : el("p", { class: "fine" }, "No destination of the kind chat, collector or syslog yet.")),
      work: async (form, password) => {
        const ids = [...form.querySelectorAll("[data-stream]")].filter((box) => box.checked).map((box) => box.dataset.stream);
        await api("POST", "destinations/stream", { password, destinations: ids });
        toast("The audit log stream is changed");
        location.reload();
      },
    });
  const stream = chosen.length
    ? table(
        ["Destination", "Behind", "Gaps", "Last failure"],
        chosen.map((d) => row(el("span", {}, d.name, el("small", { class: "soft block" }, TYPES[d.kind])), el("td", { class: "num" }, d.state.behind == null ? "" : `${numbers.format(d.state.behind)} bytes`), el("td", { class: "num" }, d.state.gaps ? `${plural(d.state.gaps, "gap")}, ${plural(d.state.skipped, "entry", "entries")} skipped` : "None"), d.state.failure ? el("span", {}, state("bad", "Failing"), el("small", { class: "soft block fail-text" }, d.state.failure)) : state("good", "Fine"))),
        "Destinations of the audit log stream",
      )
    : empty("The audit log goes nowhere", "Choose destinations to get every entry of the audit log. A syslog receiver gets the address of the peer, the others do not, and none gets a contact or a subject.", mine ? el("button", { type: "button", class: "main", onclick: edit }, "Choose destinations") : null);
  holder.append(
    el("h2", { class: "set-title" }, "Alerts"),
    ...(Array.isArray(alertNodes) ? alertNodes : [alertNodes]),
    el("h2", { class: "set-title" }, "Kinds of events"),
    kinds,
    el("div", { class: "row" }, el("h2", { class: "set-title" }, "Audit log stream"), mine && chosen.length ? iconButton("edit", "Change the destinations of the audit log stream", edit) : null),
    stream,
    el("p", { class: "soft" }, el("a", { href: "#/audit" }, "Open the audit log"), " to filter it and export it as CSV or JSON lines. "),
  );
  return holder;
}
