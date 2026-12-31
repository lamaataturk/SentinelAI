"use strict";
/* The SentinelAI team: one original robot per real part of the pipeline. Everything is drawn here as SVG and moved
   by small springs, so any pose blends into the next. The page decides WHAT a robot does (from real events); this
   file only knows how that looks. window.Robot(kind, options) -> { el, pose(), look(), lookAt(), hop() } */
(() => {
  const NS = "http://www.w3.org/2000/svg";
  const media = matchMedia("(prefers-reduced-motion: reduce)");
  let calm = media.matches;
  const s = (tag, attrs, ...kids) => {
    const el = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs || {})) if (v != null) el.setAttribute(k, v);
    el.append(...kids.flat().filter(Boolean));
    return el;
  };
  const KINDS = {                      // head: width, height, corner; ey = eye height; build = body width
    capture: { color: "#3b82f6", deep: "#1e40af", light: "#93c5fd", head: [104, 78, 38], build: 62, eye: [15, 21] },
    detection: { color: "#a78bfa", deep: "#5b21b6", light: "#ddd6fe", head: [98, 92, 30], build: 56, eye: [17, 24] },
    investigation: { color: "#22d3ee", deep: "#0e7490", light: "#a5f3fc", head: [106, 86, 43], build: 58, eye: [18, 18] },
    response: { color: "#fb923c", deep: "#c2410c", light: "#fed7aa", head: [118, 82, 22], build: 80, eye: [18, 21] },
    reporting: { color: "#34d399", deep: "#047857", light: "#a7f3d0", head: [92, 80, 28], build: 54, eye: [14, 22] },
  };
  const MOUTH = { smile: "M-10 0 Q0 9 10 0", grin: "M-13 -2 Q0 15 13 -2 Z", flat: "M-8 2 H8", oh: "M-5 2 a5 6 0 1 0 10 0 a5 6 0 1 0 -10 0", wobble: "M-12 3 q4 -6 8 0 t8 0 t8 0", small: "M-5 1 Q0 5 5 1" };
  let serial = 0;
  const all = new Set();

  class Spring {
    constructor(v, k = 90, d = 13) { this.v = v; this.to = v; this.s = 0; this.k = k; this.d = d; }
    step(dt) { if (calm) { this.v = this.to; return; } this.s += ((this.to - this.v) * this.k - this.s * this.d) * dt; this.v += this.s * dt; }
  }

  class Robot {
    constructor(kind, { head = false } = {}) {
      this.kind = kind; this.c = KINDS[kind]; this.id = "rb" + (++serial); this.headOnly = head;
      this.mood = "idle"; this.phase = Math.random() * 10; this.nextBlink = 1 + Math.random() * 4; this.blinkAt = -1; this.gaze = null;
      this.sp = { hx: new Spring(0), hy: new Spring(0), hr: new Spring(0), ex: new Spring(0, 160, 20), ey: new Spring(0, 160, 20), turn: new Spring(0, 70, 14), lean: new Spring(0, 60, 11), hop: new Spring(0, 140, 10),
        lx: new Spring(46, 110, 15), ly: new Spring(200, 110, 15), rx: new Spring(154, 110, 15), ry: new Spring(200, 110, 15), wide: new Spring(1, 120, 14), happy: new Spring(0, 160, 24), prop: new Spring(0, 90, 13) };
      this.build(); all.add(this); this.frame(0, 0);
    }
    build() {
      const c = this.c, id = this.id, [w, h, r] = c.head, X = 100, HY = 92;
      const g = (name, a, b, extra) => s("linearGradient", { id: id + name, x1: 0, y1: 0, x2: extra || 0, y2: 1 }, s("stop", { offset: 0, "stop-color": a }), s("stop", { offset: 1, "stop-color": b }));
      const defs = s("defs", {}, g("shell", "#ffffff", "#b9c6e2", .3), g("tint", c.light, c.color, .2), g("deep", c.color, c.deep), g("face", "#16233f", "#070d1c"));
      const url = (n) => `url(#${id}${n})`;
      this.shadow = s("ellipse", { cx: X, cy: 250, rx: 46, ry: 7, fill: "#000", opacity: .35 });
      /* legs and body */
      const bw = c.build, legs = s("g", {}, [-1, 1].map((k) => s("g", {}, s("rect", { x: X + k * bw * .26 - 6, y: 212, width: 12, height: 26, rx: 5, fill: "#63739a" }), s("rect", { x: X + k * bw * .28 - 14, y: 232, width: 28, height: 15, rx: 7.5, fill: url("deep") }))));
      this.badge = s("circle", { cx: X, cy: 181, r: 9, fill: c.color });
      const emblem = { capture: "M-4 2 a5.5 5.5 0 0 1 8 0 M-7 -1.5 a9.5 9.5 0 0 1 14 0 M0 5 v.1", detection: "M-5 0 h10 M0 -5 v10", investigation: "M-4 -3 L4 -3 L0 4 Z", response: "M0 -5.5 L5 -3 V1 C5 4 2 6 0 6.5 C-2 6 -5 4 -5 1 V-3 Z", reporting: "M-4 -4 h8 M-4 0 h8 M-4 4 h5" }[this.kind];
      const torso = s("g", {}, s("rect", { x: X - 9, y: 134, width: 18, height: 18, fill: "#7384ab" }), s("path", { d: `M${X - bw / 2} 160 q0 -16 16 -16 h${bw - 32} q16 0 16 16 l5 36 q1 24 -20 24 h${-(bw - 30)} q-21 0 -20 -24 Z`, fill: url("shell") }),
        s("path", { d: `M${X - bw / 2 - 3} 200 q${bw / 2 + 3} 14 ${bw + 6} 0 q0 20 -20 20 h${-(bw - 34)} q-20 0 -20 -20 Z`, fill: url("tint"), opacity: .9 }),
        s("circle", { cx: X, cy: 181, r: 14, fill: "#0b1428" }), this.badge, s("path", { d: emblem, transform: `translate(${X} 181)`, fill: "none", stroke: "#fff", "stroke-width": 2, "stroke-linecap": "round", "stroke-linejoin": "round" }));
      this.body = s("g", {}, legs, torso);
      /* head: shell, ears, hat or antenna, then the dark glass face that can turn away */
      const top = HY - h / 2, ear = (k) => s("rect", { x: X + k * (w / 2 + 2) - 8, y: HY - 15, width: 16, height: 30, rx: 7, fill: url("deep") });
      const hat = {
        capture: [s("path", { d: `M${X} ${top + 3} V${top - 14}`, stroke: "#8797bd", "stroke-width": 5 }), this.dish = s("g", { transform: `translate(${X} ${top - 18})` }, s("path", { d: "M-21 -9 A24 24 0 0 0 21 -9 Z", fill: url("tint") }), s("path", { d: "M0 -8 V-20", stroke: "#cbd5e1", "stroke-width": 3 }), s("circle", { cy: -22, r: 4.5, fill: c.light }))],
        detection: [s("path", { d: `M${X - 58} ${top + 13} q58 -19 116 0 q-4 9 -58 9 t-58 -9 Z`, fill: url("deep") }), s("path", { d: `M${X - 33} ${top + 8} q-1 -33 14 -33 q10 0 19 6 q9 -6 19 -6 q15 0 14 33 q-33 -9 -66 0 Z`, fill: url("tint") }), s("path", { d: `M${X - 33} ${top + 7} q33 -10 66 0 v-9 q-33 -9 -66 0 Z`, fill: "#2e1065" })],
        investigation: [-1, 1].map((k) => [s("path", { d: `M${X + k * 22} ${top + 6} q${k * 4} -14 ${k * 14} -21`, stroke: "#8797bd", "stroke-width": 4, fill: "none" }), s("circle", { cx: X + k * 37, cy: top - 17, r: 6.5, fill: url("tint") })]),
        response: [s("path", { d: `M${X - 30} ${top + 3} q0 -21 30 -21 t30 21 Z`, fill: url("deep") }), this.lamp = s("circle", { cx: X, cy: top - 13, r: 7, fill: c.light })],
        reporting: [s("path", { d: `M${X} ${top + 3} V${top - 13}`, stroke: "#8797bd", "stroke-width": 4 }), s("path", { d: `M${X} ${top - 12} q3 -19 23 -18 q-1 19 -23 18 Z`, fill: url("tint") }), s("path", { d: `M${X} ${top - 12} q-3 -12 -15 -13 q1 13 15 13 Z`, fill: url("deep") })],
      }[this.kind];
      const shell = s("rect", { x: X - w / 2, y: top, width: w, height: h, rx: r, fill: url("shell") });
      this.back = s("g", { opacity: 0 }, [-9, 0, 9].map((y) => s("rect", { x: X - 17, y: HY + y - 2, width: 34, height: 4, rx: 2, fill: "#8b9ac0" })), s("circle", { cx: X, cy: HY + 24, r: 4, fill: c.color }));
      const fw = w - 20, fh = h - 24, [ew, eh] = c.eye, gap = fw * .235;
      const glass = s("rect", { x: -fw / 2, y: -fh / 2, width: fw, height: fh, rx: Math.max(10, r - 12), fill: url("face") });
      const shine = s("path", { d: `M${-fw / 2 + 11} ${-fh / 2 + 13} q3 -7 12 -7 h11`, stroke: "#fff", "stroke-opacity": .28, "stroke-width": 3, fill: "none", "stroke-linecap": "round" });
      this.eye = [-1, 1].map((k) => { const lid = s("rect", { x: -ew / 2, y: -eh / 2, width: ew, height: eh, rx: Math.min(ew, eh) / 2, fill: c.light }), arc = s("path", { d: `M${-ew * .6} 4 Q0 -${eh * .62} ${ew * .6} 4`, stroke: c.light, "stroke-width": 5, "stroke-linecap": "round", fill: "none", opacity: 0 }), cross = s("path", { d: "M-6 -6 L6 6 M6 -6 L-6 6", stroke: "#fb7185", "stroke-width": 5, "stroke-linecap": "round", opacity: 0 });
        const spark = s("circle", { cx: ew * .16, cy: -eh * .2, r: 2.6, fill: "#fff" }), ring = this.kind === "investigation" ? s("circle", { r: ew * .82, fill: "none", stroke: c.color, "stroke-width": 2.2, opacity: .75 }) : null;
        return { k, gap, lid, arc, cross, spark, g: s("g", {}, ring, lid, spark, arc, cross) }; });
      this.mouth = s("path", { d: MOUTH.smile, stroke: c.light, "stroke-width": 3.5, "stroke-linecap": "round", "stroke-linejoin": "round", fill: "none" });
      this.cheeks = s("g", { opacity: .0 }, [-1, 1].map((k) => s("ellipse", { cx: k * fw * .37, cy: fh * .2, rx: 6, ry: 3.5, fill: "#fb7185" })));
      this.beam = this.kind === "detection" ? s("rect", { x: -fw / 2 + 4, y: 0, width: fw - 8, height: 2.5, rx: 1, fill: c.color, opacity: 0 }) : null;
      this.look3d = s("g", {}, this.eye.map((e) => e.g), this.mouth, this.cheeks);
      this.face = s("g", {}, glass, this.beam, this.look3d, shine);
      this.head = s("g", {}, ear(-1), ear(1), hat, shell, this.back, this.face);
      this.quest = s("g", { opacity: 0, transform: `translate(${X + w / 2 + 12} ${top - 6})` }, s("path", { d: "M-6 -6 a7 7 0 1 1 9 7 q-3 1.5 -3 6 M0 14 v.1", fill: "none", stroke: "#fcd34d", "stroke-width": 5, "stroke-linecap": "round" }));
      /* arms are drawn from shoulder to hand, whatever the hand does; tools travel with the hands */
      const arm = () => [s("path", { fill: "none", stroke: "#5b6b93", "stroke-width": 13, "stroke-linecap": "round" }), s("path", { fill: "none", stroke: "#b7c4e0", "stroke-width": 7, "stroke-linecap": "round" })];
      const hand = (k) => s("g", {}, s("circle", { r: 11.5, fill: url("deep") }), s("circle", { cx: k * 5, cy: -9, r: 5, fill: url("deep") }), s("circle", { r: 6, fill: c.light, opacity: .55 }));
      this.armL = arm(); this.armR = arm(); this.handL = hand(1); this.handR = hand(-1);
      this.tool = {
        capture: s("g", {}, s("path", { d: "M-14 -8 L0 -16 L14 -8 V8 L0 16 L-14 8 Z", fill: url("tint"), stroke: c.deep, "stroke-width": 2, "stroke-linejoin": "round" }), s("path", { d: "M-14 -8 L0 0 L14 -8 M0 0 V16", stroke: c.deep, "stroke-width": 2, fill: "none" })),
        detection: s("g", {}, s("path", { d: "M0 6 V-10", stroke: "#8797bd", "stroke-width": 7, "stroke-linecap": "round" }), s("rect", { x: -13, y: -33, width: 26, height: 24, rx: 6, fill: "#101a33", stroke: c.color, "stroke-width": 3 }), this.scope = s("path", { d: "M-8 -21 h4 l3 -6 l4 11 l2 -5 h3", stroke: c.light, "stroke-width": 2, fill: "none", "stroke-linejoin": "round" })),
        investigation: s("g", {}, s("path", { d: "M3 5 L-4 -10", stroke: "#8797bd", "stroke-width": 7, "stroke-linecap": "round" }), s("circle", { cx: -11, cy: -25, r: 16, fill: "#a5f3fc", "fill-opacity": .22, stroke: c.color, "stroke-width": 4.5 }), s("path", { d: "M-19 -29 q3 -7 9 -7", stroke: "#fff", "stroke-width": 2.5, fill: "none", "stroke-linecap": "round" })),
        response: s("g", {}, s("path", { d: "M0 -34 L27 -24 V-2 C27 17 14 28 0 34 C-14 28 -27 17 -27 -2 V-24 Z", fill: url("tint"), stroke: "#fff7ed", "stroke-width": 3.5, "stroke-linejoin": "round" }), s("path", { d: "M0 -25 L19 -18 V-2 C19 11 10 20 0 24 Z", fill: c.deep, opacity: .5 }), this.mark = s("path", { d: "M-10 -1 L-3 7 L11 -9", stroke: "#fff", "stroke-width": 5, fill: "none", "stroke-linecap": "round", "stroke-linejoin": "round" })),
        reporting: s("g", {}, s("path", { d: "M-17 -24 h24 l10 10 v38 h-34 Z", fill: "#f8fafc", stroke: c.deep, "stroke-width": 2.2, "stroke-linejoin": "round" }), s("path", { d: "M7 -24 v10 h10", fill: "none", stroke: c.deep, "stroke-width": 2.2 }), this.lines = s("path", { d: "M-10 -9 h13 M-10 -1 h20 M-10 7 h20 M-10 15 h12", stroke: c.color, "stroke-width": 3, "stroke-linecap": "round", "stroke-dasharray": 65, "stroke-dashoffset": 0 })),
      }[this.kind];
      this.toolRight = ["detection", "investigation"].includes(this.kind);
      const front = this.toolRight ? [this.armL, this.handL, this.armR, this.tool, this.handR] : [this.armR, this.handR, this.armL, this.handL, this.tool];
      this.lift = s("g", {}, this.body, this.head, this.quest, front.flat());
      this.el = s("svg", { viewBox: this.headOnly ? "34 26 132 122" : "-12 0 224 262", "aria-hidden": "true", class: "robot robot-" + this.kind }, defs, this.headOnly ? this.head : [this.shadow, this.lift]);
      if (this.headOnly) this.lift.remove();
    }
    /* poses: idle monitor work alarm talk shield done error offline wave cheer cover away confused lean */
    pose(name) { if (name !== this.mood) { this.mood = name; this.since = performance.now() / 1000; } return this; }
    look(x, y) { this.gaze = [Math.max(-1, Math.min(1, x)), Math.max(-1, Math.min(1, y))]; }
    lookAt(px, py) {
      const b = this.el.getBoundingClientRect(); if (!b.width) return;
      const dx = px - (b.left + b.width / 2), dy = py - (b.top + b.height * .36), far = Math.hypot(dx, dy) || 1, pull = Math.min(1, far / 220);
      this.look(dx / far * pull, dy / far * pull);
    }
    hop(power = 1) { if (!calm) this.sp.hop.s = -330 * power; }
    frame(t, dt) {
      const p = this.sp, m = this.mood, a = t + this.phase, wave = Math.sin, [gx, gy] = this.gaze || [wave(a * .5) * .35, wave(a * .33) * .2], since = t - (this.since || 0);
      const HEAD = 92, set = (o) => { for (const k in o) p[k].to = o[k]; }, idleY = calm ? 0 : wave(a * 1.7) * 1.8;
      let mouth = "smile", hold = this.toolRight ? "r" : "l", cheeks = 0, dim = false, quest = 0, eyeColor = this.c.light, cross = 0;
      let L = [44, 202], R = [156, 202];
      if (hold === "l") L = { response: [48, 186], reporting: [52, 184], capture: [58, 190] }[this.kind]; else R = this.kind === "detection" ? [150, 182] : [152, 180];
      const base = { hx: gx * 5, hy: gy * 4 + idleY, hr: gx * 4, ex: gx * 10, ey: gy * 7, turn: 0, lean: gx * 1.5, wide: 1, happy: 0 };
      if (m === "monitor") { base.hx = wave(a * .9) * 7; base.ex = wave(a * .9) * 11; base.hr = wave(a * .9) * 4; }
      else if (m === "work") { base.ey = 6; base.hy = 4 + idleY; mouth = "flat"; if (hold === "l") R = [122 + wave(a * 13) * 9, 184]; else L = [78 + wave(a * 13) * 9, 190]; }
      else if (m === "alarm") { base.wide = 1.22; mouth = "oh"; eyeColor = "#fdba74"; base.lean = 3; if (hold === "l") R = [160, 118 + wave(a * 9) * 4]; else { L = [40, 118 + wave(a * 9) * 4]; } }
      else if (m === "talk") { base.ex = 11; base.hr = 5; base.lean = 4; mouth = wave(a * 14) > 0 ? "oh" : "small"; R = hold === "r" ? [172, 158] : [176, 160 + wave(a * 5) * 4]; }
      else if (m === "shield") { mouth = "flat"; base.lean = 2; base.wide = .92; if (hold === "l") L = [104, 176]; else L = [92, 170]; }
      else if (m === "done") { base.happy = 1; mouth = "grin"; cheeks = .55; }
      else if (m === "error") { cross = 1; mouth = "wobble"; base.hr = -6; base.hy = 8; }
      else if (m === "offline") { base.wide = .1; mouth = "flat"; base.hy = 11; base.hr = 5; base.hx = 0; base.ex = 0; base.ey = 7; dim = true; }
      else if (m === "wave") { R = [174 + wave(a * 9) * 11, 78]; base.hr = 6; base.lean = 3; mouth = "grin"; cheeks = .5; if (hold === "r") { L = [26 + wave(a * 9) * 11, 78]; R = [152, 180]; base.hr = -6; } }
      else if (m === "cheer") { L = [28, 70 + wave(a * 11) * 9]; R = [172, 70 - wave(a * 11) * 9]; base.happy = 1; mouth = "grin"; cheeks = .7; base.hr = wave(a * 6) * 6; }
      else if (m === "cover") { base.hx = 0; base.ex = 0; base.hy = 7; base.hr = 0; mouth = "small"; cheeks = .6; base.wide = .1; L = [79, HEAD + 4]; R = [121, HEAD + 4]; if (this.kind === "response") L = [100, HEAD + 6]; if (this.kind === "response") R = [156, 202]; if (this.kind === "reporting") { L = [100, HEAD + 5]; R = [128, HEAD + 30]; } }
      else if (m === "away") { base.turn = 1; base.hx = -7; base.hr = -4; base.lean = -3; }
      else if (m === "confused") { quest = 1; mouth = "wobble"; base.hr = 13; base.hx = 5; base.ey = -4; if (hold === "l") R = [148, 60 + wave(a * 10) * 3]; else L = [52, 60 + wave(a * 10) * 3]; }
      else if (m === "lean") { base.lean = 9; base.hx = 11 + gx * 3; base.hr = 6; base.hy = 2 + gy * 3 + idleY; mouth = "small"; }
      set(base); set({ lx: L[0], ly: L[1], rx: R[0], ry: R[1], hop: 0, prop: m === "cover" ? 1 : 0 });
      for (const k in p) p[k].step(dt);
      /* blinking, each robot on its own rhythm */
      this.nextBlink -= dt; if (this.nextBlink <= 0) { this.blinkAt = t; this.nextBlink = 2 + Math.random() * 4.5; }
      const b = t - this.blinkAt, blink = !calm && b < .16 ? Math.max(.08, Math.abs(b - .08) / .08) : 1;
      const turn = p.turn.v, hop = Math.min(0, p.hop.v);
      this.head.setAttribute("transform", `translate(${p.hx.v} ${p.hy.v}) rotate(${p.hr.v} 100 134)`);
      this.face.setAttribute("transform", `translate(${100 + turn * 44} ${HEAD}) scale(${Math.max(.02, 1 - turn * .96)} 1)`); this.face.setAttribute("opacity", turn > .88 ? 0 : 1); this.back.setAttribute("opacity", Math.max(0, turn * 1.6 - .6));
      this.look3d.setAttribute("transform", `translate(${p.ex.v} ${p.ey.v})`);
      for (const e of this.eye) {
        const odd = m === "confused" ? (e.k > 0 ? 1.16 : .74) : 1, hy = p.happy.v;
        e.g.setAttribute("transform", `translate(${e.k * e.gap} -4)`); e.lid.setAttribute("transform", `scale(${Math.min(1.2, .55 + p.wide.v * .45) * odd} ${Math.max(.08, p.wide.v * blink * odd)})`);
        e.lid.setAttribute("fill", eyeColor); e.lid.setAttribute("opacity", cross ? 0 : 1 - Math.min(1, hy * 1.4)); e.spark.setAttribute("opacity", cross || hy > .3 || blink < .6 || p.wide.v < .5 ? 0 : .95); e.arc.setAttribute("opacity", cross ? 0 : Math.max(0, hy * 1.6 - .6)); e.cross.setAttribute("opacity", cross);
      }
      this.mouth.setAttribute("d", MOUTH[mouth]); this.mouth.setAttribute("fill", mouth === "grin" ? this.c.light : "none"); this.mouth.setAttribute("transform", `translate(0 ${this.c.head[1] * .21})`); this.cheeks.setAttribute("opacity", cheeks);
      if (this.beam) { const on = ["work", "monitor", "alarm"].includes(m) && !calm; this.beam.setAttribute("opacity", on ? .75 : 0); this.beam.setAttribute("y", wave(a * 2.6) * this.c.head[1] * .3); }
      if (this.dish && !calm) this.dish.setAttribute("transform", `translate(100 ${HEAD - this.c.head[1] / 2 - 18}) rotate(${wave(a * (m === "work" ? 3 : .8)) * 17})`);
      if (this.lamp) this.lamp.setAttribute("fill", ["alarm", "shield"].includes(m) && wave(a * 11) > 0 ? "#f43f5e" : this.c.light);
      if (this.lines) this.lines.setAttribute("stroke-dashoffset", m === "work" && !calm ? 65 - (since * 45) % 65 : 0);
      this.el.classList.toggle("robot-dim", dim);
      if (this.headOnly) return;
      this.quest.setAttribute("opacity", quest);
      this.lift.setAttribute("transform", `translate(0 ${hop}) rotate(${p.lean.v} 100 246)`); this.shadow.setAttribute("rx", 46 + hop * .25);
      const w = this.c.build / 2, reach = (parts, hand, sx, hx, hy, k) => {
        const mx = (sx + hx) / 2 + k * (16 - Math.min(14, Math.abs(hy - 164) * .07)), my = (164 + hy) / 2 + 12, d = `M${sx} 162 Q${mx} ${my} ${hx} ${hy}`; parts.forEach((x) => x.setAttribute("d", d)); hand.setAttribute("transform", `translate(${hx} ${hy})`); };
      reach(this.armL, this.handL, 100 - w + 1, p.lx.v, p.ly.v, -1); reach(this.armR, this.handR, 100 + w - 1, p.rx.v, p.ry.v, 1);
      const hx = hold === "l" ? p.lx.v : p.rx.v, hy = hold === "l" ? p.ly.v : p.ry.v, big = this.kind === "response" ? 1 + p.prop.v * .55 : this.kind === "reporting" ? 1 + p.prop.v * .75 : 1;
      const hide = p.prop.v > .5 && !["response", "reporting"].includes(this.kind);
      this.tool.setAttribute("transform", `translate(${hx + (this.kind === "capture" ? -2 : 0)} ${hy + (this.kind === "capture" ? -16 : this.kind === "reporting" && !p.prop.v ? -8 : 0)}) scale(${big}) rotate(${p.lean.v * .5 + (m === "cheer" ? wave(a * 8) * 9 : 0)})`); this.tool.setAttribute("opacity", hide ? 0 : 1);
    }
    remove() { all.delete(this); this.el.remove(); }
  }
  let last = 0;
  function tick(ms) {
    const t = ms / 1000, dt = Math.min(.033, t - last || .016); last = t;
    if (!document.hidden) for (const r of all) if (r.el.isConnected) r.frame(t, dt);
    requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);
  Robot.colors = Object.fromEntries(Object.entries(KINDS).map(([k, v]) => [k, v.color]));
  Robot.calm = (on) => { if (on !== undefined) calm = on; return calm; };
  media.addEventListener("change", () => { calm = media.matches; });
  window.Robot = Robot;
})();
