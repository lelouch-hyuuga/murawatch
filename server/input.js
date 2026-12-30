import { HttpError } from './http.js';

export const text = (value, max, label) => {
  const s = String(value ?? '').trim();
  if (!s) throw new HttpError(400, `${label} is required.`);
  if (s.length > max) throw new HttpError(400, `${label} is too long.`);
  return s;
};
export const optional = (value, max) => String(value ?? '').trim().slice(0, max);
export const emailOf = (value) => {
  const s = text(value, 200, 'Email');
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s)) throw new HttpError(400, 'Enter a valid email address.');
  return s.toLowerCase();
};
export const oneOf = (value, list, message) => {
  if (!list.includes(value)) throw new HttpError(400, message);
  return value;
};
export const whole = (value, min, max, message) => {
  const n = Number(value);
  if (value === null || value === '' || !Number.isInteger(n) || n < min || n > max) throw new HttpError(400, message);
  return n;
};
