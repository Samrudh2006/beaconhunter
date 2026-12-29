/* Which tab the console opens on.
 *
 * A capture whose finding is a DNS tunnel used to open on Beacons, which is empty,
 * so the panel read "No findings match this filter" while the verdict chip said
 * 1 finding. One click to a screen that reads as nothing found, on a capture that
 * found something.
 *
 * The rule is here, in one place, because a guard has to be able to run it: the
 * thresholds are the console's own (the ones findings() uses), the order is the
 * order the tabs are drawn in, and a capture with no finding anywhere keeps the
 * plain empty state on Beacons rather than being sent somewhere else to look busy.
 */
var TAB_ORDER = ["beacons", "sessions", "dns"];
var TAB_LABEL = { beacons: "Beacons", sessions: "Sessions", dns: "DNS tunnels" };
var TAB_THRESHOLD = { beacons: 45, sessions: 50, dns: 45 };

function tabCounts(d) {
  d = d || {};
  return {
    beacons: (d.beacons || []).filter((b) => (b.score || 0) >= TAB_THRESHOLD.beacons).length,
    sessions: (d.sessions || []).filter((s) => (s.score || 0) >= TAB_THRESHOLD.sessions).length,
    dns: (d.dns_tunnels || []).filter((t) => (t.score || 0) >= TAB_THRESHOLD.dns).length,
  };
}

function pickTab(counts) {
  for (var i = 0; i < TAB_ORDER.length; i++) {
    if ((counts[TAB_ORDER[i]] || 0) > 0) return TAB_ORDER[i];
  }
  return "beacons";
}

function tabNote(tab, counts) {
  var total = TAB_ORDER.reduce(function (n, k) { return n + (counts[k] || 0); }, 0);
  if (!total) return "";
  var here = counts[tab] || 0;
  var others = TAB_ORDER.filter(function (k) { return k !== tab && (counts[k] || 0) > 0; });
  // Say it whenever the console did not open on the tab it opens by default, and
  // whenever more than one tab has rows - the reader should never have to work out
  // why they are looking at DNS tunnels.
  if (tab === "beacons" && !others.length) return "";
  return "opened on " + TAB_LABEL[tab] + ": that is where " + here +
    (here === 1 ? " finding is" : " findings are") + " in this capture" +
    (others.length ? " (" + others.map(function (k) { return TAB_LABEL[k]; }).join(" and ") +
      " also " + (others.length === 1 ? "has rows" : "have rows") + ")" : "");
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { TAB_ORDER: TAB_ORDER, TAB_LABEL: TAB_LABEL, TAB_THRESHOLD: TAB_THRESHOLD,
                     tabCounts: tabCounts, pickTab: pickTab, tabNote: tabNote };
}
