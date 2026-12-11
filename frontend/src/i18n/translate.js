// Pure lookup behind the `t` store, kept free of Svelte and JSON imports so
// node tests can exercise it.

function lookup(table, key) {
  let value = table;
  for (const k of key.split('.')) {
    if (!value || typeof value !== 'object') return undefined;
    value = value[k];
  }
  return typeof value === 'string' ? value : undefined;
}

// translate returns the string for key in lang, falling back to English
// when lang lacks it and to the key itself when English lacks it too.
// {name} placeholders are filled from params; unknown ones are kept.
export function translate(translations, lang, key, params = {}) {
  const value = lookup(translations[lang], key) ?? lookup(translations.en, key);
  if (value === undefined) return key;
  return value.replace(/\{(\w+)\}/g, (_, name) => params[name] ?? `{${name}}`);
}
