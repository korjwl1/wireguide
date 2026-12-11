import { writable, derived, get } from 'svelte/store';
import en from './en.json';
import ko from './ko.json';
import ja from './ja.json';
import zh from './zh.json';
import es from './es.json';
import { translate } from './translate.js';

const translations = { en, ko, ja, zh, es };

// `locale` is the current UI language. Components don't usually touch it
// directly — they subscribe to the `t` derived store below via `$t(...)`.
export const locale = writable('en');

export function detectLanguage() {
  const nav = navigator.language || 'en';
  const short = nav.split('-')[0];
  if (translations[short]) return short;
  return 'en';
}

export function setLanguage(lang) {
  if (translations[lang]) {
    locale.set(lang);
  }
}

export function getLanguage() {
  return get(locale);
}

// `t` is a Svelte derived store that yields a translator function bound
// to the current locale. Components use it as `$t('some.key')` inside
// templates — the `$` auto-subscribes, and because the store emits a new
// closure whenever the locale changes, every `$t(...)` call re-evaluates
// automatically. This is the idiomatic Svelte i18n pattern (same as
// `svelte-i18n`), conceptually equivalent to Swift's `L.tr("key")`.
export const t = derived(locale, ($locale) => (key, params) => translate(translations, $locale, key, params));

// Initialize with detected language
locale.set(detectLanguage());
