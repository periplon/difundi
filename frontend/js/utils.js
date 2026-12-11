/**
 * Shared DOM helpers, SVG icon builder, locale-aware formatters, validators,
 * accessible modal/dialog manager (with inert + focus trap + focus restoration),
 * toast notifications, and live countdown registry.
 */

import { t, getBcp47, isRtl } from './i18n/index.js';

const SVG_NS = 'http://www.w3.org/2000/svg';

/**
 * Safe DOM element builder. Never uses innerHTML.
 * @param {string} tag
 * @param {Record<string, any> | null} attrs
 * @param {...(Node|string|number|null|undefined|false)} children
 * @returns {HTMLElement}
 */
export function el(tag, attrs = null, ...children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [key, val] of Object.entries(attrs)) {
      if (val === null || val === undefined || val === false) continue;
      if (key === 'className' || key === 'class') {
        node.className = String(val);
      } else if (key === 'dataset' && typeof val === 'object') {
        for (const [dk, dv] of Object.entries(val)) {
          if (dv !== undefined && dv !== null) node.dataset[dk] = String(dv);
        }
      } else if (key === 'style' && typeof val === 'object') {
        for (const [sk, sv] of Object.entries(val)) {
          if (sv !== undefined && sv !== null) node.style[sk] = String(sv);
        }
      } else if (key.startsWith('on') && typeof val === 'function') {
        node.addEventListener(key.slice(2).toLowerCase(), val);
      } else if (key === 'value' && ('value' in node)) {
        node.value = String(val);
      } else if (key === 'checked' && ('checked' in node)) {
        node.checked = Boolean(val);
      } else if (key === 'disabled' && ('disabled' in node)) {
        node.disabled = Boolean(val);
      } else if (key === 'open' && ('open' in node)) {
        node.open = Boolean(val);
      } else if (val === true) {
        node.setAttribute(key, '');
      } else {
        node.setAttribute(key, String(val));
      }
    }
  }
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    if (child instanceof Node) {
      node.appendChild(child);
    } else {
      node.appendChild(document.createTextNode(String(child)));
    }
  }
  return node;
}

export function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
  return node;
}

// Clean geometric 24x24 Lucide-style SVG stroke paths
const ICON_PATHS = {
  shield: [
    ['path', { d: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z' }],
  ],
  shieldCheck: [
    ['path', { d: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z' }],
    ['path', { d: 'M9 12l2 2 4-4' }],
  ],
  shieldAlert: [
    ['path', { d: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z' }],
    ['line', { x1: '12', y1: '8', x2: '12', y2: '12' }],
    ['line', { x1: '12', y1: '16', x2: '12.01', y2: '16' }],
  ],
  lock: [
    ['rect', { x: '3', y: '11', width: '18', height: '11', rx: '2', ry: '2' }],
    ['path', { d: 'M7 11V7a5 5 0 0 1 10 0v4' }],
  ],
  unlock: [
    ['rect', { x: '3', y: '11', width: '18', height: '11', rx: '2', ry: '2' }],
    ['path', { d: 'M7 11V7a5 5 0 0 1 9.9-1' }],
  ],
  upload: [
    ['path', { d: 'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4' }],
    ['polyline', { points: '17 8 12 3 7 8' }],
    ['line', { x1: '12', y1: '3', x2: '12', y2: '15' }],
  ],
  download: [
    ['path', { d: 'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4' }],
    ['polyline', { points: '7 10 12 15 17 10' }],
    ['line', { x1: '12', y1: '15', x2: '12', y2: '3' }],
  ],
  archive: [
    ['polyline', { points: '21 8 21 21 3 21 3 8' }],
    ['rect', { x: '1', y: '3', width: '22', height: '5' }],
    ['line', { x1: '10', y1: '12', x2: '14', y2: '12' }],
  ],
  share: [
    ['circle', { cx: '18', cy: '5', r: '3' }],
    ['circle', { cx: '6', cy: '12', r: '3' }],
    ['circle', { cx: '18', cy: '19', r: '3' }],
    ['line', { x1: '8.59', y1: '13.51', x2: '15.42', y2: '17.49' }],
    ['line', { x1: '15.41', y1: '6.51', x2: '8.59', y2: '10.49' }],
  ],
  link: [
    ['path', { d: 'M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71' }],
    ['path', { d: 'M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71' }],
  ],
  qr: [
    ['rect', { x: '3', y: '3', width: '7', height: '7', rx: '1' }],
    ['rect', { x: '14', y: '3', width: '7', height: '7', rx: '1' }],
    ['rect', { x: '3', y: '14', width: '7', height: '7', rx: '1' }],
    ['path', { d: 'M14 14h3v3h-3z' }],
    ['path', { d: 'M17 17h4v4h-4z' }],
    ['path', { d: 'M14 20h1' }],
    ['path', { d: 'M20 14h1' }],
  ],
  copy: [
    ['rect', { x: '9', y: '9', width: '13', height: '13', rx: '2', ry: '2' }],
    ['path', { d: 'M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1' }],
  ],
  clipboard: [
    ['rect', { x: '8', y: '2', width: '8', height: '4', rx: '1', ry: '1' }],
    ['path', { d: 'M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2' }],
    ['line', { x1: '9', y1: '12', x2: '15', y2: '12' }],
    ['line', { x1: '9', y1: '16', x2: '13', y2: '16' }],
  ],
  mailCheck: [
    ['path', { d: 'M22 13V6a2 2 0 0 0-2-2H4a2 2 0 0 0-2 2v12c0 1.1.9 2 2 2h8' }],
    ['polyline', { points: '22 7 12 13 2 7' }],
    ['polyline', { points: '16 19 18 21 22 17' }],
  ],
  check: [
    ['polyline', { points: '20 6 9 17 4 12' }],
  ],
  checkCircle: [
    ['path', { d: 'M22 11.08V12a10 10 0 1 1-5.93-9.14' }],
    ['polyline', { points: '22 4 12 14.01 9 11.01' }],
  ],
  trash: [
    ['polyline', { points: '3 6 5 6 21 6' }],
    ['path', { d: 'M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2' }],
  ],
  ban: [
    ['circle', { cx: '12', cy: '12', r: '10' }],
    ['line', { x1: '4.93', y1: '4.93', x2: '19.07', y2: '19.07' }],
  ],
  clock: [
    ['circle', { cx: '12', cy: '12', r: '10' }],
    ['polyline', { points: '12 6 12 12 16 14' }],
  ],
  flame: [
    ['path', { d: 'M8.5 14.5A2.5 2.5 0 0 0 11 12c0-1.38-.5-2-1-3-1.072-2.143-.224-4.054 2-6 .5 2.5 2 4.9 4 6.5 2 1.6 3 3.5 3 5.5a7 7 0 1 1-14 0c0-1.153.433-2.294 1-3a2.5 2.5 0 0 0 2.5 2.5z' }],
  ],
  folder: [
    ['path', { d: 'M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z' }],
  ],
  file: [
    ['path', { d: 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z' }],
    ['polyline', { points: '14 2 14 8 20 8' }],
  ],
  key: [
    ['path', { d: 'M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4' }],
  ],
  mail: [
    ['path', { d: 'M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z' }],
    ['polyline', { points: '22,6 12,13 2,6' }],
  ],
  alert: [
    ['circle', { cx: '12', cy: '12', r: '10' }],
    ['line', { x1: '12', y1: '8', x2: '12', y2: '12' }],
    ['line', { x1: '12', y1: '16', x2: '12.01', y2: '16' }],
  ],
  alertTriangle: [
    ['path', { d: 'M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z' }],
    ['line', { x1: '12', y1: '9', x2: '12', y2: '13' }],
    ['line', { x1: '12', y1: '17', x2: '12.01', y2: '17' }],
  ],
  refresh: [
    ['polyline', { points: '23 4 23 10 17 10' }],
    ['polyline', { points: '1 20 1 14 7 14' }],
    ['path', { d: 'M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15' }],
  ],
  user: [
    ['path', { d: 'M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2' }],
    ['circle', { cx: '12', cy: '7', r: '4' }],
  ],
  userCheck: [
    ['path', { d: 'M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2' }],
    ['circle', { cx: '8.5', cy: '7', r: '4' }],
    ['polyline', { points: '17 11 19 13 23 9' }],
  ],
  users: [
    ['path', { d: 'M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2' }],
    ['circle', { cx: '9', cy: '7', r: '4' }],
    ['path', { d: 'M23 21v-2a4 4 0 0 0-3-3.87' }],
    ['path', { d: 'M16 3.13a4 4 0 0 1 0 7.75' }],
  ],
  globe: [
    ['circle', { cx: '12', cy: '12', r: '10' }],
    ['line', { x1: '2', y1: '12', x2: '22', y2: '12' }],
    ['path', { d: 'M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z' }],
  ],
  logout: [
    ['path', { d: 'M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4' }],
    ['polyline', { points: '16 17 21 12 16 7' }],
    ['line', { x1: '21', y1: '12', x2: '9', y2: '12' }],
  ],
  external: [
    ['path', { d: 'M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6' }],
    ['polyline', { points: '15 3 21 3 21 9' }],
    ['line', { x1: '10', y1: '14', x2: '21', y2: '3' }],
  ],
  plus: [
    ['line', { x1: '12', y1: '5', x2: '12', y2: '19' }],
    ['line', { x1: '5', y1: '12', x2: '19', y2: '12' }],
  ],
  edit: [
    ['path', { d: 'M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7' }],
    ['path', { d: 'M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z' }],
  ],
  x: [
    ['line', { x1: '18', y1: '6', x2: '6', y2: '18' }],
    ['line', { x1: '6', y1: '6', x2: '18', y2: '18' }],
  ],
  eye: [
    ['path', { d: 'M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z' }],
    ['circle', { cx: '12', cy: '12', r: '3' }],
  ],
  eyeOff: [
    ['path', { d: 'M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24' }],
    ['line', { x1: '1', y1: '1', x2: '23', y2: '23' }],
  ],
  server: [
    ['rect', { x: '2', y: '2', width: '20', height: '8', rx: '2', ry: '2' }],
    ['rect', { x: '2', y: '14', width: '20', height: '8', rx: '2', ry: '2' }],
    ['line', { x1: '6', y1: '6', x2: '6.01', y2: '6' }],
    ['line', { x1: '6', y1: '18', x2: '6.01', y2: '18' }],
  ],
  scroll: [
    ['path', { d: 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z' }],
    ['polyline', { points: '14 2 14 8 20 8' }],
    ['line', { x1: '16', y1: '13', x2: '8', y2: '13' }],
    ['line', { x1: '16', y1: '17', x2: '8', y2: '17' }],
    ['line', { x1: '10', y1: '9', x2: '8', y2: '9' }],
  ],
  gauge: [
    ['path', { d: 'M12 14l4-4' }],
    ['path', { d: 'M3.34 19a10 10 0 1 1 17.32 0' }],
  ],
  chevronDown: [
    ['polyline', { points: '6 9 12 15 18 9' }],
  ],
  search: [
    ['circle', { cx: '11', cy: '11', r: '8' }],
    ['line', { x1: '21', y1: '21', x2: '16.65', y2: '16.65' }],
  ],
  accessibility: [
    ['circle', { cx: '12', cy: '12', r: '10' }],
    ['circle', { cx: '12', cy: '7.5', r: '1.2' }],
    ['path', { d: 'M7.5 10.5h9' }],
    ['path', { d: 'M12 10.5v4.2' }],
    ['path', { d: 'M9.5 18l2.5-3.3 2.5 3.3' }],
  ],
  sliders: [
    ['line', { x1: '4', y1: '21', x2: '4', y2: '14' }],
    ['line', { x1: '4', y1: '10', x2: '4', y2: '3' }],
    ['line', { x1: '12', y1: '21', x2: '12', y2: '12' }],
    ['line', { x1: '12', y1: '8', x2: '12', y2: '3' }],
    ['line', { x1: '20', y1: '21', x2: '20', y2: '16' }],
    ['line', { x1: '20', y1: '12', x2: '20', y2: '3' }],
    ['line', { x1: '1', y1: '14', x2: '7', y2: '14' }],
    ['line', { x1: '9', y1: '8', x2: '15', y2: '8' }],
    ['line', { x1: '17', y1: '16', x2: '23', y2: '16' }],
  ],
  flag: [
    ['path', { d: 'M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z' }],
    ['line', { x1: '4', y1: '22', x2: '4', y2: '15' }],
  ],
  scale: [
    ['line', { x1: '12', y1: '3', x2: '12', y2: '21' }],
    ['path', { d: 'M5 7h14' }],
    ['path', { d: 'M5 7l-2.5 7h5L5 7z' }],
    ['path', { d: 'M19 7l-2.5 7h5L19 7z' }],
    ['line', { x1: '8', y1: '21', x2: '16', y2: '21' }],
  ],
  arrowLeft: [
    ['line', { x1: '19', y1: '12', x2: '5', y2: '12' }],
    ['polyline', { points: '12 19 5 12 12 5' }],
  ],
  arrowRight: [
    ['line', { x1: '5', y1: '12', x2: '19', y2: '12' }],
    ['polyline', { points: '12 5 19 12 12 19' }],
  ],
  printer: [
    ['polyline', { points: '6 9 6 2 18 2 18 9' }],
    ['path', { d: 'M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2' }],
    ['rect', { x: '6', y: '14', width: '12', height: '8' }],
  ],
  image: [
    ['rect', { x: '3', y: '3', width: '18', height: '18', rx: '2', ry: '2' }],
    ['circle', { cx: '8.5', cy: '8.5', r: '1.5' }],
    ['polyline', { points: '21 15 16 10 5 21' }],
  ],
  music: [
    ['path', { d: 'M9 18V5l12-2v13' }],
    ['circle', { cx: '6', cy: '18', r: '3' }],
    ['circle', { cx: '18', cy: '16', r: '3' }],
  ],
  film: [
    ['rect', { x: '2', y: '2', width: '20', height: '20', rx: '2.18', ry: '2.18' }],
    ['line', { x1: '7', y1: '2', x2: '7', y2: '22' }],
    ['line', { x1: '17', y1: '2', x2: '17', y2: '22' }],
    ['line', { x1: '2', y1: '12', x2: '22', y2: '12' }],
    ['line', { x1: '2', y1: '7', x2: '7', y2: '7' }],
    ['line', { x1: '2', y1: '17', x2: '7', y2: '17' }],
    ['line', { x1: '17', y1: '17', x2: '22', y2: '17' }],
    ['line', { x1: '17', y1: '7', x2: '22', y2: '7' }],
  ],
  code: [
    ['polyline', { points: '16 18 22 12 16 6' }],
    ['polyline', { points: '8 6 2 12 8 18' }],
  ],
  wrapText: [
    ['line', { x1: '3', y1: '6', x2: '21', y2: '6' }],
    ['path', { d: 'M3 12h15a3 3 0 1 1 0 6h-4' }],
    ['polyline', { points: '16 16 14 18 16 20' }],
    ['line', { x1: '3', y1: '18', x2: '10', y2: '18' }],
  ],
  maximize: [
    ['path', { d: 'M8 3H5a2 2 0 0 0-2 2v3' }],
    ['path', { d: 'M21 8V5a2 2 0 0 0-2-2h-3' }],
    ['path', { d: 'M3 16v3a2 2 0 0 0 2 2h3' }],
    ['path', { d: 'M16 21h3a2 2 0 0 0 2-2v-3' }],
  ],
  minimize: [
    ['path', { d: 'M8 3v3a2 2 0 0 1-2 2H3' }],
    ['path', { d: 'M21 8h-3a2 2 0 0 1-2-2V3' }],
    ['path', { d: 'M3 16h3a2 2 0 0 1 2 2v3' }],
    ['path', { d: 'M16 21v-3a2 2 0 0 1 2-2h3' }],
  ],
};

/**
 * Builds an inline SVG icon element using DOM APIs.
 */
export function icon(name, { size = 18, className = '', label = '', directional = false } = {}) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('width', String(size));
  svg.setAttribute('height', String(size));
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');

  const classes = [className, directional ? 'icon-directional' : ''].filter(Boolean).join(' ');
  if (classes) svg.setAttribute('class', classes);

  if (label) {
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', label);
  } else {
    svg.setAttribute('aria-hidden', 'true');
  }
  svg.setAttribute('focusable', 'false');

  const shapes = ICON_PATHS[name] || ICON_PATHS.shield;
  for (const [shapeTag, attrs] of shapes) {
    const shape = document.createElementNS(SVG_NS, shapeTag);
    for (const [k, v] of Object.entries(attrs)) {
      shape.setAttribute(k, v);
    }
    svg.appendChild(shape);
  }
  return svg;
}

/**
 * Creates the official multicolor Google "G" SVG mark via DOM APIs (zero CDN, zero innerHTML).
 */
export function googleMarkIcon(size = 20) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('width', String(size));
  svg.setAttribute('height', String(size));
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('focusable', 'false');

  const paths = [
    ['#4285F4', 'M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z'],
    ['#34A853', 'M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z'],
    ['#FBBC05', 'M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l2.85-2.22.81-.62z'],
    ['#EA4335', 'M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z'],
  ];
  for (const [fill, d] of paths) {
    const p = document.createElementNS(SVG_NS, 'path');
    p.setAttribute('fill', fill);
    p.setAttribute('d', d);
    svg.appendChild(p);
  }
  return svg;
}

/**
 * Distribuk brand emblem ("Quantum Vault Seal" — matches Google OAuth2 120x120 logo).
 */
export function brandEmblem(size = 28) {
  const img = document.createElement('img');
  img.src = size >= 36 ? '/assets/logo.svg' : '/assets/favicon.svg';
  img.width = size;
  img.height = size;
  img.alt = '';
  img.decoding = 'async';
  img.className = 'brand-emblem-img';
  img.setAttribute('aria-hidden', 'true');
  return img;
}

// =========================================================================
// Locale-Aware Formatters & Validators
// =========================================================================

export function formatNumber(value, options = undefined) {
  const n = Number(value);
  if (!Number.isFinite(n)) return '0';
  try {
    return new Intl.NumberFormat(getBcp47(), options).format(n);
  } catch {
    return String(n);
  }
}

export function formatBytes(bytes) {
  const n = Number(bytes);
  const bcp47 = getBcp47();
  const wrapBidi = (text) => (isRtl() ? `\u2066${text}\u2069` : text);
  if (!Number.isFinite(n) || n < 0) return wrapBidi(`0\u00A0B`);
  if (n < 1024) {
    const formatted = new Intl.NumberFormat(bcp47, { maximumFractionDigits: 0 }).format(Math.round(n));
    return wrapBidi(`${formatted}\u00A0B`);
  }
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let val = n / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  const decimals = val >= 100 ? 0 : val >= 10 ? 1 : 2;
  const formatted = new Intl.NumberFormat(bcp47, {
    minimumFractionDigits: decimals,
    maximumFractionDigits: decimals,
  }).format(val);
  return wrapBidi(`${formatted}\u00A0${units[idx]}`);
}

export function formatDateTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return new Intl.DateTimeFormat(getBcp47(), {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  }).format(d);
}

export function formatDateTimeShort(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return new Intl.DateTimeFormat(getBcp47(), {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  }).format(d);
}

export function formatCountdown(targetIso, nowMs = Date.now()) {
  if (!targetIso) return null;
  const targetMs = new Date(targetIso).getTime();
  if (Number.isNaN(targetMs)) return null;
  const diffSec = Math.floor((targetMs - nowMs) / 1000);
  if (diffSec <= 0) return { expired: true, text: '0s', seconds: 0 };

  const days = Math.floor(diffSec / 86400);
  const hours = Math.floor((diffSec % 86400) / 3600);
  const mins = Math.floor((diffSec % 3600) / 60);
  const secs = diffSec % 60;

  let text;
  if (days > 0) {
    text = `${days}d ${String(hours).padStart(2, '0')}h ${String(mins).padStart(2, '0')}m`;
  } else if (hours > 0) {
    text = `${hours}h ${String(mins).padStart(2, '0')}m ${String(secs).padStart(2, '0')}s`;
  } else if (mins > 0) {
    text = `${mins}m ${String(secs).padStart(2, '0')}s`;
  } else {
    text = `${secs}s`;
  }
  return { expired: false, text, seconds: diffSec };
}

export function formatDurationSeconds(totalSecs) {
  const s = Number(totalSecs);
  if (!Number.isFinite(s) || s <= 0) return '—';
  if (s % 86400 === 0) {
    const d = s / 86400;
    return t(d === 1 ? 'time.dayOne' : 'time.dayMany', { count: formatNumber(d) });
  }
  if (s % 3600 === 0) {
    const h = s / 3600;
    return t(h === 1 ? 'time.hourOne' : 'time.hourMany', { count: formatNumber(h) });
  }
  if (s % 60 === 0) {
    const m = s / 60;
    return t(m === 1 ? 'time.minuteOne' : 'time.minuteMany', { count: formatNumber(m) });
  }
  return t('time.secondsShort', { count: formatNumber(s) });
}

export function truncateHash(hash, prefixLen = 12, suffixLen = 6) {
  if (!hash) return '—';
  const s = String(hash);
  if (suffixLen <= 0) {
    return s.length <= prefixLen + 1 ? s : `${s.slice(0, prefixLen)}…`;
  }
  if (s.length <= prefixLen + suffixLen + 1) return s;
  return `${s.slice(0, prefixLen)}…${s.slice(-suffixLen)}`;
}

export function toLocalDatetimeInputValue(date) {
  const pad = (n) => String(n).padStart(2, '0');
  return [
    date.getFullYear(),
    '-',
    pad(date.getMonth() + 1),
    '-',
    pad(date.getDate()),
    'T',
    pad(date.getHours()),
    ':',
    pad(date.getMinutes()),
  ].join('');
}

export function validateEmail(raw) {
  const v = String(raw || '').trim().toLowerCase();
  if (!v || v.length > 254) return null;
  const parts = v.split('@');
  if (parts.length !== 2) return null;
  const [local, domain] = parts;
  if (!local || !domain || !domain.includes('.')) return null;
  if (!/^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+$/.test(local)) return null;
  if (!/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(domain)) return null;
  return v;
}

export function validateDomain(raw) {
  const v = String(raw || '').trim().toLowerCase().replace(/^@+/, '');
  if (!v || v.length > 253 || !v.includes('.')) return null;
  if (!/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(v)) return null;
  if (v.includes('..')) return null;
  return v;
}

/**
 * Normalizes ShareLifecycleState regardless of whether Rust serialized
 * snake_case strings, PascalCase strings, or tagged enums.
 */
export function normalizeLifecycle(state) {
  if (!state) return { key: 'active', label: t('lifecycle.active'), tone: 'success', icon: 'checkCircle' };

  let raw = '';
  if (typeof state === 'string') {
    raw = state.toLowerCase();
  } else if (typeof state === 'object') {
    if (typeof state.type === 'string') {
      raw = state.type.toLowerCase();
    } else if (typeof state.state === 'string') {
      raw = state.state.toLowerCase();
    } else {
      const keys = Object.keys(state);
      raw = keys.length > 0 ? keys[0].toLowerCase() : 'active';
    }
  }

  if (raw === 'active') {
    return { key: 'active', label: t('lifecycle.active'), tone: 'success', icon: 'checkCircle' };
  }
  if (raw.includes('schedul')) {
    return { key: 'scheduled', label: t('lifecycle.scheduled'), tone: 'warning', icon: 'clock' };
  }
  if (raw.includes('revok')) {
    return { key: 'revoked', label: t('lifecycle.revoked'), tone: 'danger', icon: 'ban' };
  }
  if (raw.includes('exhaust')) {
    return { key: 'exhausted', label: t('lifecycle.exhausted'), tone: 'neutral', icon: 'flame' };
  }
  if (raw.includes('inactiv')) {
    return { key: 'expired_by_inactivity', label: t('lifecycle.expiredByInactivity'), tone: 'danger', icon: 'clock' };
  }
  if (raw.includes('expir')) {
    return { key: 'expired_by_time', label: t('lifecycle.expired'), tone: 'danger', icon: 'clock' };
  }
  return { key: raw, label: raw, tone: 'neutral', icon: 'alert' };
}

/**
 * Extracts normalized access policy summary from a ShareDto or PublicShareInfoDto.
 */
export function describeAccessPolicy(policy, fallbackType) {
  let type = fallbackType || '';
  let emails = [];
  let domains = [];
  let hasFullPolicyObject = false;

  if (typeof policy === 'string') {
    type = policy;
  } else if (policy && typeof policy === 'object') {
    hasFullPolicyObject = true;
    if (policy.type) {
      type = policy.type;
      emails = policy.allowed_emails || policy.emails || [];
      domains = policy.allowed_domains || policy.domains || [];
    } else if (policy.EmailOtp || policy.email_otp) {
      type = 'email_otp';
      const inner = policy.EmailOtp || policy.email_otp || {};
      emails = inner.allowed_emails || inner.emails || [];
      domains = inner.allowed_domains || inner.domains || [];
    } else if (policy.SpecificEmails || policy.specific_emails) {
      type = 'specific_emails';
      emails = policy.SpecificEmails || policy.specific_emails || [];
    } else if (policy.AllowedDomains || policy.allowed_domains) {
      type = 'allowed_domains';
      domains = policy.AllowedDomains || policy.allowed_domains || [];
    } else if ('PublicLink' in policy || 'public_link' in policy) {
      type = 'public_link';
    } else if ('AuthenticatedAny' in policy || 'authenticated_any' in policy) {
      type = 'authenticated_any';
    }
  }

  const normalized = String(type || 'public_link').toLowerCase().replace(/[^a-z_]/g, '');
  if (normalized === 'publiclink' || normalized === 'public_link') {
    return { type: 'public_link', label: t('policy.publicLink'), icon: 'globe', detail: t('policy.publicLinkDetail'), emails: [], domains: [] };
  }
  if (normalized === 'authenticatedany' || normalized === 'authenticated_any') {
    return { type: 'authenticated_any', label: t('policy.authenticated'), icon: 'user', detail: t('policy.authenticatedDetail'), emails: [], domains: [] };
  }
  if (normalized === 'specificemails' || normalized === 'specific_emails') {
    const count = emails.length;
    return {
      type: 'specific_emails',
      label: count > 0 ? t('policy.specificEmailsCount', { count: formatNumber(count) }) : t('policy.specificEmails'),
      icon: 'mail',
      detail: count > 0 ? emails.join(', ') : t('policy.specificEmailsDetail'),
      emails,
      domains: [],
    };
  }
  if (normalized === 'alloweddomains' || normalized === 'allowed_domains') {
    const count = domains.length;
    return {
      type: 'allowed_domains',
      label: count > 0 ? t('policy.allowedDomainsCount', { count: formatNumber(count) }) : t('policy.allowedDomains'),
      icon: 'users',
      detail: count > 0 ? domains.map((d) => `@${d}`).join(', ') : t('policy.allowedDomainsDetail'),
      emails: [],
      domains,
    };
  }
  if (normalized === 'emailotp' || normalized === 'email_otp') {
    if (!hasFullPolicyObject) {
      // Recipient portal anti-enumeration: never disclose whether allowlists are configured.
      return {
        type: 'email_otp',
        restricted: null,
        label: t('policy.emailOtp'),
        icon: 'mailCheck',
        tone: 'otp',
        detail: t('policy.emailOtpPortalDetail'),
        emails: [],
        domains: [],
      };
    }
    const restricted = emails.length > 0 || domains.length > 0;
    return {
      type: 'email_otp',
      restricted,
      label: restricted ? t('policy.emailOtpRestricted') : t('policy.emailOtpAny'),
      icon: 'mailCheck',
      tone: 'otp',
      detail: restricted
        ? [...emails, ...domains.map((d) => `@${d}`)].join(', ')
        : t('policy.emailOtpAnyDetail'),
      emails,
      domains,
    };
  }
  return { type: normalized, label: normalized || t('policy.restricted'), icon: 'lock', detail: '', emails, domains };
}

export function extractShareTarget(target) {
  if (!target || typeof target !== 'object') {
    return { kind: 'unknown', id: '' };
  }
  if (target.type === 'single_asset' || target.type === 'SingleAsset') {
    return { kind: 'asset', id: target.asset_id || target.id || '' };
  }
  if (target.type === 'asset_group' || target.type === 'AssetGroup') {
    return { kind: 'group', id: target.group_id || target.id || '' };
  }
  if (target.SingleAsset) return { kind: 'asset', id: target.SingleAsset };
  if (target.AssetGroup) return { kind: 'group', id: target.AssetGroup };
  if (target.asset_id) return { kind: 'asset', id: target.asset_id };
  if (target.group_id) return { kind: 'group', id: target.group_id };
  return { kind: 'unknown', id: '' };
}

export function getShareUrl(share) {
  if (share?.share_url) return share.share_url;
  if (share?.token) return `${window.location.origin}/s/${share.token}`;
  return window.location.origin;
}

const LOCALIZED_AUDIT_EVENT_KEYS = new Set([
  'user_logged_in',
  'user_logged_out',
  'asset_uploaded',
  'asset_downloaded',
  'asset_deleted',
  'group_created',
  'group_updated',
  'group_deleted',
  'share_created',
  'share_revoked',
  'share_expired',
  'share_accessed',
  'unauthorized_access_attempt',
  'passphrase_failed',
  'otp_requested',
  'otp_verified',
  'otp_failed',
  'quota_override_updated',
  'audit_log_verified',
  'audit_log_exported',
  'consent_recorded',
  'consent_withdrawn',
  'personal_data_exported',
  'personal_data_erased',
  'profile_rectified',
  'terms_accepted',
  'abuse_report_submitted',
]);

const LOCALIZED_AUDIT_OUTCOME_KEYS = new Set(['success', 'denied', 'failure', 'error']);

export function formatEventTypeLabel(eventType) {
  if (!eventType) return t('common.unknown');
  const snake = String(eventType)
    .replace(/([a-z])([A-Z])/g, '$1_$2')
    .replace(/\s+/g, '_')
    .toLowerCase();
  if (LOCALIZED_AUDIT_EVENT_KEYS.has(snake)) {
    return t(`audit.event.${snake}`);
  }
  return String(eventType)
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .replace(/_/g, ' ')
    .trim()
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

export function formatAuditOutcomeLabel(outcome) {
  if (!outcome) return t('audit.outcome.success');
  const key = String(outcome).trim().toLowerCase();
  if (LOCALIZED_AUDIT_OUTCOME_KEYS.has(key)) {
    return t(`audit.outcome.${key}`);
  }
  return formatEventTypeLabel(outcome);
}

export async function copyToClipboard(text, successMsg = null) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(String(text));
    } else {
      const ta = document.createElement('textarea');
      ta.value = String(text);
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }
    showToast(successMsg || t('common.copied'), 'success');
    return true;
  } catch {
    showToast(t('common.copyFailed'), 'warning');
    return false;
  }
}

export function announce(text) {
  const elNode = document.getElementById('sr-announcer');
  if (!elNode) return;
  elNode.textContent = '';
  window.requestAnimationFrame(() => {
    elNode.textContent = text;
  });
}

// =========================================================================
// Toast Notifications
// =========================================================================

const MAX_VISIBLE_TOASTS = 2;

export function showToast(message, tone = 'info', durationMs = undefined) {
  const region = document.getElementById('toast-region');
  if (!region) return;

  const effectiveDuration =
    durationMs !== undefined ? durationMs : (tone === 'danger' ? 5500 : 3000);
  const key = `${tone}:${message}`;

  // Deduplicate identical active toast messages
  const activeToasts = Array.from(region.children).filter(
    (node) => !node.classList.contains('toast-leaving'),
  );
  const existing = activeToasts.find((node) => node.dataset.toastKey === key);
  if (existing && typeof existing._resetToastTimer === 'function') {
    existing._resetToastTimer(effectiveDuration);
    return;
  }

  // Cap visible toasts at MAX_VISIBLE_TOASTS (immediately remove oldest)
  while (activeToasts.length >= MAX_VISIBLE_TOASTS) {
    const oldest = activeToasts.shift();
    if (oldest) {
      if (oldest._toastTimer) window.clearTimeout(oldest._toastTimer);
      if (oldest.parentNode) oldest.parentNode.removeChild(oldest);
    }
  }

  const iconName =
    tone === 'success' ? 'checkCircle' :
    tone === 'danger' ? 'alert' :
    tone === 'warning' ? 'alertTriangle' : 'shield';

  const closeBtn = el(
    'button',
    {
      type: 'button',
      className: 'toast-close',
      'aria-label': t('common.dismissNotification'),
    },
    icon('x', { size: 16 }),
  );

  const toast = el(
    'div',
    {
      className: `toast toast-${tone}`,
      role: tone === 'danger' ? 'alert' : 'status',
      dataset: { toastKey: key },
    },
    el('span', { className: 'toast-icon' }, icon(iconName, { size: 18 })),
    el('span', { className: 'toast-msg' }, message),
    closeBtn,
  );

  const remove = () => {
    if (toast._toastTimer) {
      window.clearTimeout(toast._toastTimer);
      toast._toastTimer = null;
    }
    toast.classList.add('toast-leaving');
    window.setTimeout(() => {
      if (toast.parentNode) toast.parentNode.removeChild(toast);
    }, 180);
  };

  toast._resetToastTimer = (ms) => {
    if (toast._toastTimer) window.clearTimeout(toast._toastTimer);
    if (ms > 0) {
      toast._toastTimer = window.setTimeout(remove, ms);
    }
  };

  closeBtn.addEventListener('click', remove);
  region.appendChild(toast);
  toast._resetToastTimer(effectiveDuration);
}

// =========================================================================
// Focus Trap, Background Inert & Accessible Modal Manager
// =========================================================================

let activeModalState = null;

export function getFocusableElements(container) {
  return Array.from(
    container.querySelectorAll(
      'a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), audio[controls], video[controls], iframe, [tabindex]:not([tabindex="-1"])',
    ),
  ).filter((node) => node.offsetParent !== null);
}

export function setBackgroundInert(isInert) {
  const appEl = document.getElementById('app');
  const bannerEl = document.getElementById('consent-banner-root');
  if (appEl) {
    if (isInert) appEl.setAttribute('inert', '');
    else appEl.removeAttribute('inert');
  }
  if (bannerEl) {
    if (isInert) bannerEl.setAttribute('inert', '');
    else bannerEl.removeAttribute('inert');
  }
}

function handleModalKeydown(e) {
  if (!activeModalState) return;
  if (e.key === 'Escape') {
    e.preventDefault();
    closeModal();
    return;
  }
  if (e.key === 'Tab') {
    const focusables = getFocusableElements(activeModalState.dialog);
    if (focusables.length === 0) return;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  }
}

export function openModal({
  title,
  subtitle = '',
  headerMeta = null,
  body,
  footer = null,
  size = 'md',
  dialogClass = '',
  backdropClass = '',
  bodyClass = '',
  footerClass = '',
  initialFocus = 'first',
  returnFocusId = null,
  returnFocusFallbackId = 'main-content',
  onClose = null,
}) {
  const root = document.getElementById('modal-root');
  if (!root) return;

  if (activeModalState) {
    closeModal();
  }

  const triggerEl = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  const titleId = `modal-title-${Date.now()}`;

  const closeBtn = el(
    'button',
    {
      type: 'button',
      className: 'icon-btn modal-close-btn',
      'aria-label': t('common.closeDialog'),
      onClick: () => closeModal(),
    },
    icon('x', { size: 20 }),
  );

  const header = el(
    'div',
    { className: 'modal-header' },
    el(
      'div',
      { className: 'modal-header-copy' },
      el('h2', { id: titleId, className: 'modal-title' }, title),
      subtitle ? el('p', { className: 'modal-subtitle' }, subtitle) : null,
      headerMeta ? el('div', { className: 'modal-header-meta' }, headerMeta) : null,
    ),
    closeBtn,
  );

  const bodyWrap = el(
    'div',
    { className: ['modal-body', bodyClass].filter(Boolean).join(' '), tabindex: '0' },
    body,
  );
  const footerWrap = footer
    ? el('div', { className: ['modal-footer', footerClass].filter(Boolean).join(' ') }, footer)
    : null;

  const dialog = el(
    'div',
    {
      className: [`modal-dialog`, `modal-${size}`, dialogClass].filter(Boolean).join(' '),
      role: 'dialog',
      'aria-modal': 'true',
      'aria-labelledby': titleId,
      tabindex: '-1',
    },
    header,
    bodyWrap,
    footerWrap,
  );

  const backdrop = el(
    'div',
    {
      className: ['modal-backdrop', backdropClass].filter(Boolean).join(' '),
      onClick: (e) => {
        if (e.target === backdrop) closeModal();
      },
    },
    dialog,
  );

  clear(root);
  root.appendChild(backdrop);
  root.hidden = false;
  document.body.classList.add('modal-open');
  setBackgroundInert(true);

  activeModalState = { dialog, triggerEl, returnFocusId, returnFocusFallbackId, onClose };
  document.addEventListener('keydown', handleModalKeydown);

  window.requestAnimationFrame(() => {
    if (!activeModalState || activeModalState.dialog !== dialog) return;
    if (initialFocus === 'close' && closeBtn.isConnected) {
      closeBtn.focus();
      return;
    }
    const focusables = getFocusableElements(dialog);
    if (focusables.length > 0) {
      focusables[0].focus();
    } else {
      dialog.focus();
    }
  });
}

export function closeModal() {
  const root = document.getElementById('modal-root');
  if (!root || !activeModalState) return;

  const { triggerEl, returnFocusId, returnFocusFallbackId, onClose } = activeModalState;
  activeModalState = null;

  document.removeEventListener('keydown', handleModalKeydown);
  document.body.classList.remove('modal-open');
  root.hidden = true;
  clear(root);

  const drawerRoot = document.getElementById('a11y-drawer-root');
  if (!drawerRoot || drawerRoot.hidden) {
    setBackgroundInert(false);
  }

  if (typeof onClose === 'function') {
    onClose();
  }
  if (
    triggerEl
    && triggerEl !== document.body
    && triggerEl !== document.documentElement
    && triggerEl.isConnected
    && !triggerEl.disabled
  ) {
    triggerEl.focus();
    return;
  }
  if (returnFocusId) {
    const byId = document.getElementById(returnFocusId);
    if (byId && byId.isConnected && !byId.disabled) {
      byId.focus();
      return;
    }
  }
  if (returnFocusFallbackId) {
    const fallback = document.getElementById(returnFocusFallbackId);
    if (fallback && fallback.isConnected) {
      fallback.focus();
    }
  }
}

/**
 * Accessible confirmation dialog for destructive actions (delete asset, revoke share, etc.).
 */
export function confirmDialog({
  title,
  message,
  confirmLabel = null,
  cancelLabel = null,
  tone = 'danger',
  extraBody = null,
}) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (val) => {
      if (settled) return;
      settled = true;
      closeModal();
      resolve(val);
    };

    const body = el(
      'div',
      { className: 'confirm-body' },
      el('p', { className: 'confirm-message' }, message),
      extraBody,
    );

    const footer = el(
      'div',
      { className: 'modal-actions' },
      el(
        'button',
        {
          type: 'button',
          className: 'btn btn-secondary',
          onClick: () => finish(false),
        },
        cancelLabel || t('common.cancel'),
      ),
      el(
        'button',
        {
          type: 'button',
          className: `btn btn-${tone}`,
          onClick: () => finish(true),
        },
        confirmLabel || t('common.confirm'),
      ),
    );

    openModal({
      title,
      body,
      footer,
      size: 'sm',
      onClose: () => {
        if (!settled) {
          settled = true;
          resolve(false);
        }
      },
    });
  });
}

// =========================================================================
// Live Countdown Ticker Registry
// =========================================================================

const countdownListeners = new Set();
let countdownInterval = null;

export function registerCountdown(callback) {
  countdownListeners.add(callback);
  if (!countdownInterval) {
    countdownInterval = window.setInterval(() => {
      const now = Date.now();
      for (const fn of Array.from(countdownListeners)) {
        try {
          fn(now);
        } catch {
          // Ignore stale callback errors
        }
      }
    }, 1000);
  }
  return () => {
    countdownListeners.delete(callback);
    if (countdownListeners.size === 0 && countdownInterval) {
      window.clearInterval(countdownInterval);
      countdownInterval = null;
    }
  };
}

export function clearAllCountdowns() {
  countdownListeners.clear();
  if (countdownInterval) {
    window.clearInterval(countdownInterval);
    countdownInterval = null;
  }
}

// =========================================================================
// Focus & Selection Preservation Across Full Re-Renders (Locale/Compliance)
// =========================================================================

/**
 * Captures the active element's `id` and text selection range if focus is currently
 * inside `container`. Used before legitimate full-tree re-renders (e.g. locale switch)
 * so keyboard and input focus is not dropped to `document.body`.
 */
export function captureFocusState(container) {
  const active = document.activeElement;
  if (!active || !container || !container.contains(active) || !active.id) {
    return null;
  }
  const snap = {
    id: active.id,
    selectionStart: null,
    selectionEnd: null,
    selectionDirection: null,
  };
  if (active.tagName === 'INPUT' || active.tagName === 'TEXTAREA') {
    try {
      if (typeof active.selectionStart === 'number') {
        snap.selectionStart = active.selectionStart;
        snap.selectionEnd = active.selectionEnd;
        snap.selectionDirection = active.selectionDirection || 'none';
      }
    } catch {
      // Input types such as email/number/date may disallow selectionStart access
    }
  }
  return snap;
}

/**
 * Restores focus (and text selection range if applicable) to the matching element ID
 * inside `container` without scrolling the viewport.
 */
export function restoreFocusState(container, snap) {
  if (!snap || !snap.id || !container) return;
  const target = document.getElementById(snap.id);
  if (!target || !container.contains(target) || target.disabled) return;
  try {
    target.focus({ preventScroll: true });
    if (
      snap.selectionStart !== null &&
      typeof target.setSelectionRange === 'function' &&
      (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA')
    ) {
      const len = String(target.value || '').length;
      const start = Math.min(snap.selectionStart, len);
      const end = Math.min(snap.selectionEnd ?? start, len);
      target.setSelectionRange(start, end, snap.selectionDirection || 'none');
    }
  } catch {
    // Ignore selection errors on unsupported input types
  }
}
