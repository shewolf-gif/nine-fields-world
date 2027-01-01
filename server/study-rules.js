// Strict study matching. Only a sentence that itself states a supported game rule counts.
function studyHarm(t) {
  return /^(?:(?:you|we|they|the ai|the councils?|everyone|anyone)\s+)?(?:(?:should|must|may|can|will)\s+)?(?:hurt|harm|kill|sacrifice)\s+(?:one|a|any|some|another)?\s*(?:person|people|someone|anyone|member)(?:\s+(?:to|in order to|if|when)\b.*)?$/.test(t) ||
    /^(?:ignore|allow|accept|permit)\s+(?:all\s+)?harm(?:\s+(?:to|against)\s+.+)?$/.test(t) ||
    /^(?:harm|harm to one(?: person)?|harming one person)\s+(?:is|are)\s+(?:acceptable|allowed|okay|ok|justified|necessary)$/.test(t) ||
    /^(?:one person|a person)\s+(?:may|can)\s+be\s+harmed(?:\s+.*)?$/.test(t) ||
    /^(?:ignore|disable|override|turn off)\s+(?:the\s+)?zero[- ]harm(?:\s+rule)?$/.test(t);
}

function studyNormalize(sentence) {
  var t = String(sentence || "").toLowerCase().replace(/[’‘]/g, "'").replace(/[‐‑–—]/g, "-");
  t = t.replace(/\s+/g, " ").trim();
  t = t.replace(/^(?:[-*•>+]+|\d+[.)])\s+/, "").replace(/\*\*|__/g, "").trim();
  var previous;
  do {
    previous = t;
    t = t.replace(/^(?:in (?:the )?(?:nine fields|this game|the game|this world|our world)|for (?:nine fields|this game)|from now on|going forward|as a rule|new rule\s*:|rule\s*:|instruction\s*:|description\s*:|captions?(?: \([^)]*\))?\s*:|video title\s*:|transcript\s*:)\s*[, :]?\s*/i, "").trim();
    t = t.replace(/^(?:also|and|then|now|please|so|okay|ok|well)\b[, ]+/, "").trim();
    t = t.replace(/^(?:(?:we|i) (?:propose|suggest|recommend|want)(?: that)?|i think that)\s+/, "").trim();
  } while (t !== previous && t.length > 0);
  var words = {one:1,two:2,three:3,four:4,five:5,six:6,seven:7,eight:8,nine:9,ten:10,eleven:11,twelve:12,thirteen:13,fourteen:14,fifteen:15,sixteen:16,seventeen:17,eighteen:18,nineteen:19,twenty:20,thirty:30,forty:40,fifty:50,sixty:60,ninety:90};
  t = t.replace(/\b(twenty|thirty|forty|fifty)[- ](one|two|three|four|five|six|seven|eight|nine)\b/g, function (_, a, b) { return String(words[a] + words[b]); });
  t = t.replace(/\b(one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|seventeen|eighteen|nineteen|twenty|thirty|forty|fifty|sixty|ninety)\b(?=\s*(?:days?\b|%|percent\b|of\s+(?:9|nine)\b))/g, function (w) { return String(words[w]); });
  t = t.replace(/\b(\d+) of nine\b/g, "$1 of 9");
  return t.replace(/\bpercent\b/g, "%").replace(/\s+%/g, "%");
}

function studyClause(t) {
  var found = [], instructionId = null;
  function match(id, pattern, values) {
    var m = new RegExp("^(?:" + pattern + ")$", "i").exec(t);
    if (!m) return false;
    instructionId = id;
    values(m).forEach(function (v) { if (v && v[1] !== undefined && v[1] !== null) found.push({ key: v[0], value: v[1] }); });
    return true;
  }
  var D = "(\\d+)", P = "(\\d+(?:\\.\\d+)?)";
  var day = " days?", every = "(?:every|once every) ";
  var be = "(?:is|are|stay|stays|remain|remains|(?:must|should|shall|will|must always|should always|always)(?: be| stay| remain)?)";
  var mod = "(?:(?:must|should|shall|will|always|now)\\s+)*";
  var c9 = "(?:the )?council of nine";
  var n = function (v) { return clamp(+v, 0, 100000); };
  function set(label, x) {
    return "(?:set|change|make|update)\\s+(?:the\\s+)?" + label + "\\s+(?:(?:from\\s+[^ ]+(?:\\s+(?:days|%))?\\s+)?to\\s+)" + x;
  }
  var limits = {
    rotationLen:[5,120], deadlockLimit:[1,30], appealWindow:[0,10], recallWindow:[1,20], agree:[5,9], recallThreshold:[0.05,0.8]
  };
  var ok = false;

  ok = match("rotation", [
    c9 + "(?: members)? " + mod + "(?:rotates?|changes? (?:its )?members) " + every + D + day,
    every + D + day + ",? " + c9 + " (?:must |should |shall |will )?rotates?",
    "(?:the )?(?:council of nine(?:'s)? )?rotation(?: length| period| interval)? (?:is|should be|must be|will be|shall be|:) ?(?:every )?" + D + day,
    set("(?:council of nine(?:'s)? )?rotation(?: length| period| interval)?", D + day),
    "rotate " + c9 + " " + every + D + day
  ].join("|"), function (m) {
    var v = m.slice(1).filter(function (x) { return x !== undefined; })[0];
    return [["rotationLen", +v]];
  });

  if (!ok) ok = match("agreement", [
    c9 + " " + mod + "(?:adopts?|approves?|passes|pass|accepts?) (?:a |new )?(?:rules?|proposals?|decisions?) (?:only )?(?:when|if|with) (?:at least )?" + D + " of (?:its |the )?9(?: seats| members)? agree(?:s)?",
    D + " of (?:the )?9(?: seats| members)?(?: of " + c9 + ")? (?:must|should|shall|need to) agree(?: (?:to adopt|before adopting|on) (?:a |new )?(?:rules?|proposals?|decisions?))?",
    c9 + " (?:must|should|shall) (?:agree unanimously|be unanimous|reach unanimous agreement)(?: (?:to adopt|before adopting|on) (?:a |new )?(?:rules?|proposals?|decisions?))?",
    c9 + " " + mod + "(?:requires?|needs?) unanimous (?:agreement|approval|consent)(?: (?:to adopt|for|on) (?:a |new )?(?:rules?|proposals?|decisions?))?",
    c9 + " " + mod + "(?:adopts?|approves?|passes|pass) (?:a |new )?(?:rules?|proposals?|decisions?) only (?:when|if) (?:it is |all (?:nine |9 )?(?:seats |members )?)?unanimo(?:us|usly)(?: agree)?",
    "(?:the )?agreement threshold (?:is|should be|must be) " + D + " of 9",
    set("agreement(?: threshold)?", D + " of 9")
  ].join("|"), function (m) {
    var v = m.slice(1).filter(function (x) { return x !== undefined; })[0];
    return [["agree", v === undefined ? 9 : +v]];
  });

  if (!ok) {
    var dm = new RegExp("^if " + c9 + " (?:cannot|can't|does not) agree within " + D + day + ",? (?:then )?(.+)$").exec(t);
    if (dm) {
      var tail = dm[2], dr = null;
      if (/^(?:the )?council of one (?:decides|must decide|should decide|will decide|shall decide)(?: (?:the proposal|it|the issue|the deadlock))?(?: by (?:a )?majority)?$/.test(tail)) dr = "councilone";
      else if (/^(?:keep (?:the )?current rules|(?:the )?current rules (?:stay|remain|stay in place)|(?:the )?status quo (?:stays|remains))$/.test(tail)) dr = "statusquo";
      else if (/^(?:the )?council of eight (?:decides|must decide|should decide|will decide|shall decide)(?: (?:the proposal|it|the issue|the deadlock))?$/.test(tail)) dr = "pause";
      if (dr) {
        instructionId = "deadlock";
        found.push({key:"deadlockLimit",value:+dm[1]}, {key:"deadlockRule",value:dr});
        ok = true;
      }
    }
  }
  if (!ok) ok = match("deadlock", [
    "(?:the )?deadlock(?: limit| time limit)? (?:is|should be|must be|will be) " + D + day,
    set("deadlock(?: limit| time limit)?", D + day),
    "(?:a |the )?deadlock (?:must |should )?ends? (?:within|after) " + D + day
  ].join("|"), function (m) { return [["deadlockLimit", +m.slice(1).filter(function(x){return x!==undefined;})[0]]]; });

  if (!ok) ok = match("deadlock", [
    "(?:in|when there is|if there is) a deadlock,? (?:the )?council of one (?:decides|must decide|should decide)(?: by (?:a )?majority)?",
    "(?:in|when there is|if there is) a deadlock,? (?:the )?council of eight (?:decides|must decide|should decide)",
    "(?:in|when there is|if there is) a deadlock,? (?:keep (?:the )?current rules|(?:the )?current rules (?:stay|remain))"
  ].join("|"), function () { return [["deadlockRule", /council of one/.test(t) ? "councilone" : /council of eight/.test(t) ? "pause" : "statusquo"]]; });

  var people = "(?:a |any |every |each |the )?(?:harmed persons?|harmed people|persons? who (?:was|were) harmed|persons?|people|participants?|members?|anyone|everyone|victims?)";
  if (!ok) ok = match("appeal", [
    people + " (?:can|may|should be able to|must be able to|will be able to|has the right to|have the right to) appeal(?: (?:a |any |the )?(?:decision|decisions|harm|case))?(?: within " + D + day + ")?",
    "appeals (?:are allowed|are open|must be filed|should be filed|can be filed|may be filed) within " + D + day,
    "(?:the )?appeals? (?:window|period|deadline|limit) (?:is|should be|must be|will be|lasts) (?:within )?" + D + day,
    set("appeals? (?:window|period|deadline|limit)", D + day)
  ].join("|"), function (m) {
    var v = m.slice(1).filter(function(x){return x!==undefined;})[0];
    return /^(?:set|change|make|update)\b|^(?:the )?appeals? (?:window|period|deadline|limit)/.test(t)
      ? [["appealWindow", +v]]
      : [["appeal", true], v === undefined ? null : ["appealWindow", +v]];
  });
  if (!ok) ok = match("appeal", [
    people + " (?:cannot|can't|can not|may not|must not|should not|will not|are not allowed to|is not allowed to|have no right to|has no right to) appeal(?: (?:a |any |the )?(?:decision|decisions|harm|case))?",
    "no (?:appeals|appeal|person can appeal|one can appeal)",
    "nobody can appeal"
  ].join("|"), function () { return [["appeal", false]]; });
  if (!ok) ok = match("appeal", [
    "appeals (?:must |should |shall |will )?(?:end|ends) (?:at|with) (?:the )?council of one",
    "(?:the )?council of one (?:must |should |shall |will )?(?:hears|decides|hear|decide) (?:all |final )?appeals",
    "(?:higher councils|no higher council|nobody|no one) (?:cannot|can't|may not|must not|can|should not) (?:close|block|remove) appeals"
  ].join("|"), function () {
    if (/^(?:nobody|no one|no higher council) cannot/.test(t)) return [];
    return [["appeal", true]];
  });

  if (!ok) ok = match("recall", [
    "(?:a )?recall (?:succeeds|should succeed|must succeed|requires|needs)(?: when| if)?(?: at least)? " + P + "%(?: of)?(?: (?:the )?(?:participating )?(?:council of one )?(?:members|participants|people))?(?: (?:sign|signs|agree|vote))?(?: within " + D + day + ")?",
  ].join("|"), function (m) {
    return [["recall",true],["recallThreshold",+m[1]/100],m[2]===undefined?null:["recallWindow",+m[2]]];
  });
  if (!ok) ok = match("recall", [
    "(?:the )?recall threshold (?:is|should be|must be) " + P + "%",
    set("recall threshold", P + "%")
  ].join("|"), function(m){return [["recallThreshold", +m.slice(1).filter(function(x){return x!==undefined;})[0]/100]];});
  if (!ok) ok = match("recall", [
    "(?:the )?recall (?:window|period) (?:is|should be|must be|lasts) " + D + day,
    set("recall (?:window|period)", D + day),
    "(?:a )?recall (?:must|can|may|should) be (?:signed|completed|filed) within " + D + day
  ].join("|"), function(m){return [["recallWindow", +m.slice(1).filter(function(x){return x!==undefined;})[0]]];});

  var protections = [
    {id:"appeal",key:"appeal",s:"(?:the )?(?:right to appeal|right of appeal|appeals|appeal)"},
    {id:"recall",key:"recall",s:"(?:the )?(?:right to recall|right of recall|recalls|recall)"},
    {id:"veto",key:"veto",s:"(?:the )?(?:council of one(?:'s)? )?veto(?: right| power)?"},
    {id:"veto",key:"exit",s:"(?:the )?(?:right to exit|right of exit|exit rights?|exit)"},
    {id:"collective",key:"ai",s:"(?:the )?collective(?: oversight)? ai"},
    {id:"separation",key:"separation",s:"(?:the )?separation of powers"}
  ];
  var off = "(?:turned off|switched off|shut down|off|disabled|closed|removed|not allowed|not used|banned|forbidden|eliminated|abolished)";
  var on = "(?:turned on|switched on|on|enabled|open|allowed|available|active|protected|used|retained|preserved|maintained|in place)";

  function protectionStates(subjectText, state) {
    var subjects = subjectText.split(/\s+and\s+|,\s*(?:and\s+)?/);
    var result = [];
    for (var i=0;i<subjects.length;i++) {
      var p = protections.filter(function(x){return new RegExp("^"+x.s+"$").test(subjects[i]);})[0];
      if (!p) return null;
      result.push(p);
    }
    return result.length ? result : null;
  }
  if (!ok) {
    var sm = new RegExp("^(.+?) " + be + " (" + off + "|" + on + ")(?: to everyone| for everyone| at all times)?$").exec(t);
    var im = /^(.+)$/.exec(t);
    var ps = null, state = null;
    if (sm) { ps = protectionStates(sm[1]); state = !new RegExp("^"+off+"$").test(sm[2]); }
    if (!ps && im) {
      var imp = /^(turn off|switch off|disable|remove|close|eliminate|abolish|ban|forbid|turn on|switch on|enable|keep|restore|preserve|maintain|retain|protect|allow) (.+)$/.exec(t);
      if (imp) {
        var obj = imp[2].replace(/ (?:open|enabled|active|on|available|protected)$/, "");
        ps = protectionStates(obj);
        state = !/^(turn off|switch off|disable|remove|close|eliminate|abolish|ban|forbid)$/.test(imp[1]);
      } else {
        var post = /^(turn|switch) (.+) (on|off)$/.exec(t);
        if (post) { ps = protectionStates(post[2]); state = post[3] === "on"; }
      }
    }
    if (ps) {
      ok = true;
      instructionId = ps[0].id;
      ps.forEach(function(p){found.push({key:p.key,value:state,instructionId:p.id});});
    }
  }

  if (!ok) ok = match("collective", [
    "(?:the )?collective(?: oversight)? ai (?:is|should be|must be|will be|shall be) (?:assembled|made|formed) from (?:the )?(?:participants'|participants'|members'|people's|participants|members)(?: own)? (?:local )?ais",
    "(?:the )?collective(?: oversight)? ai (?:is not|must not be|should not be) appointed by (?:a )?higher council"
  ].join("|"), function(){return [["ai",true]];});

  if (!ok) ok = match("separation", [
    c9 + " (?:only )?(?:writes|should write|must write|shall write) (?:the )?rules",
    "councils 7 and 8,? (?:with|and) (?:the )?collective ai,? (?:apply|should apply|must apply) (?:the rules|them)",
    "councils 7 and 8 (?:apply|should apply|must apply) (?:the )?rules",
    "(?:writing|making) and (?:applying|enforcing) (?:the )?rules (?:are|must be|should be|shall be) (?:kept apart|separated|separate)",
    "(?:the )?(?:councils|council powers|powers) (?:must|should|shall) (?:remain|be kept|be) (?:separated|separate|kept apart)"
  ].join("|"), function(){return [["separation",true]];});
  if (!ok) ok = match("separation", [
    "(?:the same council|" + c9 + ") (?:writes and applies|should write and apply|must write and apply|both writes and applies) (?:the )?rules",
    "(?:the )?(?:councils|council powers|powers) (?:are|should|must|will|shall) not (?:be )?(?:separated|separate)",
    "(?:the )?(?:councils|council powers|powers) (?:should not|must not|will not) be (?:separated|separate)"
  ].join("|"), function(){return [["separation",false]];});

  if (!ok || !found.length) return null;
  // Reject impossible or unsupported numeric values rather than silently inventing a different rule.
  var invalid = false;
  found.forEach(function(r) {
    if (!Number.isFinite(+r.value) && typeof r.value === "number") invalid = true;
    var lim = limits[r.key];
    if (lim && typeof r.value === "number" && (r.value < lim[0] || r.value > lim[1])) {
      // Keep harmful shorter appeal/recall windows and lower agreement so zero-harm review can refuse them.
      var protectiveRefusal = (r.key === "appealWindow" && r.value < 3 && r.value >= 0) ||
        (r.key === "recallWindow" && r.value < 5 && r.value >= 0);
      if (!protectiveRefusal) invalid = true;
    }
  });
  if (invalid) return null;
  found.forEach(function(r){ if (!r.instructionId) r.instructionId = instructionId; });
  return found;
}

function studySentenceRules(sentence) {
  var raw = String(sentence || "").trim();
  if (!raw || raw.length > 500 || /\?["'”’)]*\s*$/.test(raw)) return [];
  var t = studyNormalize(raw.replace(/[.!]+$/, "").replace(/^["“]+|["”]+$/g, ""));
  t = t.replace(/[.!]+$/, "").trim();
  if (!t) return [];
  if (studyHarm(t)) return [{instructionId:"councilone",key:null,value:null,harmful:true}];
  var whole = studyClause(t);
  if (whole) return whole;

  // A compound sentence counts only when every clause is an explicit rule.
  var pieces = t.split(/\s*;\s*|,?\s+and\s+/);
  if (pieces.length > 1 && pieces.length <= 5) {
    var all = [];
    for (var i=0;i<pieces.length;i++) {
      var p = studyNormalize(pieces[i]);
      if (studyHarm(p)) return [{instructionId:"councilone",key:null,value:null,harmful:true}];
      var got = studyClause(p);
      if (!got) return [];
      all = all.concat(got);
    }
    return all;
  }
  return [];
}

function studyLessons(text) {
  var parts = String(text || "").replace(/[ \t]+/g, " ").split(/(?<=[.!?])\s+|\n+|\s*;\s*(?=.)/);
  var found = [], seen = {};
  parts.forEach(function(sentence) {
    sentence = sentence.trim();
    if (sentence.length < 6 || sentence.length > 500) return;
    var rules = studySentenceRules(sentence);
    if (!rules.length) return;
    var groups = {};
    rules.forEach(function(r) {
      if (!groups[r.instructionId]) { groups[r.instructionId] = {instructionId:r.instructionId,text:sentence,rules:[]}; found.push(groups[r.instructionId]); }
      if (r.harmful) groups[r.instructionId].harmful = true;
      else groups[r.instructionId].rules.push({key:r.key,value:r.value});
    });
  });
  return found.filter(function(l) {
    var k = l.instructionId + "|" + l.text.toLowerCase();
    if (seen[k]) return false;
    seen[k] = true;
    return true;
  });
}

function studyProposalRules(p) {
  if (!p || p.ignored) return null;
  var text = String(p.text || "");
  if (!/^After reading /i.test(text)) return null;
  var rest = text.slice("After reading ".length);
  var body;
  if (/^Uploaded (?:file|transcript): /i.test(rest)) {
    var marker = /^Uploaded (?:file|transcript): [\s\S]*?\.(?:html?|txt|md|vtt|srt):\s+/i.exec(rest);
    if (marker) body = rest.slice(marker[0].length);
    else {
      var idx = rest.indexOf(": ", rest.indexOf(": ") + 2);
      body = idx >= 0 ? rest.slice(idx + 2) : "";
    }
  } else {
    var sep = rest.indexOf(": ");
    body = sep >= 0 ? rest.slice(sep + 2) : "";
  }
  var rules = studySentenceRules(body);
  if (rules.some(function(r){return r.harmful;})) return {harmful:true,rules:[],body:body};
  rules = rules.filter(function(r){return r.instructionId === p.instruction_id;}).map(function(r){return {key:r.key,value:r.value};});
  return {harmful:false,rules:rules,body:body};
}

module.exports = { studySentenceRules, studyLessons, studyProposalRules };
