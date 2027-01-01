// What the Rules page and its Rate limits tab share: the text of the policy
// as a draft, a change that the admin role checks before it stays, and the
// bar that says what the draft holds. Nothing here reaches a proxy: a draft
// is proposed and approved like any other change.
import { api, clearDraft, el, go, problem, say } from "/app.js";
import { confirmDialog, field, icon, notice, plural, tag } from "/parts.js";
import { sharedDraft, writeDraft } from "/views.js";
import { Refused, ScanError, changesBetween, scan } from "/rule-order.js";

const LABELS = { added: "added", removed: "removed", switched: "switched", edited: "written again", moved: "moved", limits: "in rate limits", packs: "in packs", traps: "in traps", other: "elsewhere in the text" };

/**
 * `active` is the version that runs, `editor` whether the person may propose.
 * `paint()` draws the list again, `reset()` forgets a selection after a
 * change that was taken back, and `settled()` runs after a change that stays.
 */
export function draftWork({ active, editor, paint, reset = () => {}, settled = () => {} }) {
  const here = { text: "", sc: null, broken: "", draft: null };
  const live = el("div", { class: "visually-hidden", role: "status", "aria-live": "polite" });
  const warnings = el("div", { "aria-live": "polite" });
  const barHolder = el("div");
  let busy = Promise.resolve();

  const sync = () => {
    here.draft = editor ? sharedDraft() : null;
    here.text = here.draft?.text ?? active.text;
    try {
      here.sc = scan(here.text);
      here.broken = "";
    } catch (error) {
      if (!(error instanceof ScanError)) throw error;
      here.sc = null;
      here.broken = error.message;
    }
  };
  sync();

  // The words go to the toast, which people see, and to the live region, which a screen reader says.
  const notify = (text) => {
    say(text);
    live.textContent = live.textContent === text ? `${text} ` : text;
  };
  const keep = (text) => {
    writeDraft(active, text);
    sync();
  };
  /**
   * Makes the text with `make`, shows it at once, and asks the admin role to
   * check it. When the check refuses, the old text comes back and the message
   * is shown. A refusal in the text operation is shown the same way.
   */
  const change = (make) => {
    const run = async () => {
      const before = here.text;
      let next;
      try {
        next = make(before, here.sc);
      } catch (error) {
        if (error instanceof Refused || error instanceof ScanError) throw Object.assign(error, { shown: true });
        throw error;
      }
      if (next === before) return;
      keep(next);
      paint();
      try {
        await api("POST", "policy/check", { text: next });
      } catch (error) {
        if (error.status === 401) throw error;
        keep(before);
        reset();
        paint();
        throw error;
      }
      warnings.replaceChildren();
      settled();
    };
    // One change at a time, in the order that people made them.
    const result = busy.then(run);
    busy = result.catch(() => {});
    return result;
  };
  const failed = (error) => {
    if (error.status === 401) return;
    warnings.replaceChildren(error instanceof Refused || error instanceof ScanError ? notice("bad", error.message) : problem(error));
    warnings.scrollIntoView?.({ block: "nearest" });
  };
  const attempt = (work) => work.catch(failed);

  const propose = (changes, words) => {
    const summary = el("input", { maxlength: 200, autocomplete: "off", required: true, value: here.draft.summary || (changes ? `Rules: ${words.join(", ")}` : "") });
    const summaryField = field("rules-summary", "What does this change do?", summary, { bound: "1 to 200 characters", check: (value) => (value.trim() ? "" : "Say in one line what the change does, so the approver knows what to look for.") });
    confirmDialog({
      title: "Propose these changes",
      text: "An approver has to look at them. Nothing reaches a proxy before that.",
      fields: summaryField,
      label: "Propose",
      work: async () => {
        const { base, text, settings } = here.draft;
        const { proposal } = await api("POST", "proposals", { base, summary: summary.value.trim(), text, ...(settings ? { settings } : {}) });
        clearDraft();
        say("The change is waiting for approval.");
        go(`changes/${proposal.id}`);
      },
    });
  };
  const paintBar = () => {
    if (!editor || !here.draft?.changed || !here.sc) return barHolder.replaceChildren();
    let changes = null;
    try {
      changes = changesBetween(here.draft.from, here.draft.text);
    } catch {
      changes = null;
    }
    const stale = here.draft.base !== active.sequence;
    const words = changes
      ? Object.entries(LABELS)
          .filter(([key]) => changes.parts[key])
          .map(([key, label]) => (key === "other" ? label : `${changes.parts[key]} ${label}`))
      : [];
    barHolder.replaceChildren(
      el(
        "div",
        { class: "draft-bar", role: "region", "aria-label": "Your draft" },
        el("span", { class: "draft-count" }, tag(changes ? plural(changes.count, "change") : "Draft"), el("span", { class: "soft" }, words.length ? words.join(", ") : "The text changed.")),
        stale ? el("span", { class: "soft" }, `It starts from version ${here.draft.base}, and version ${active.sequence} is active now.`) : null,
        el("span", { class: "row" }, el("a", { class: "button", href: "#/policy/edit" }, icon("edit"), "Review the text"), el("button", { type: "button", class: "main", onclick: () => propose(changes, words) }, icon("send"), "Propose")),
      ),
    );
  };

  return { here, live, warnings, barHolder, sync, notify, change, failed, attempt, paintBar };
}
