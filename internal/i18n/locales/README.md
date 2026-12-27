# Translations for custom builds

This version ships with [English](en.toml), [German](de.toml) and [French](fr.toml).
Each file uses a two-letter language code. The TUI embeds these catalogs
at build time. This guide is for custom builds under the
[contribution policy](../../../CONTRIBUTING.md).

## Adding a language

1. Copy `en.toml` to `<code>.toml`.
2. Set `[meta] name` to the language's own name for itself (`Français`,
   `Türkçe`). That's what the Settings tab shows.
3. Translate the values. Leave the keys as they are.
4. From the repository root, [prepare dependencies](../../../docs/BUILD.md#prepare-dependencies),
   run `go test ./internal/i18n/` and rebuild with `make build`.
5. Start the rebuilt `./pvpnex` with a matching daemon. Choose the
   language in Settings and save with **s**.

Anything you leave out falls back to English, so a partial translation
still works.

## Things to watch

- **Placeholders.** Keep `%d`, `%s`, `%v` and `%[1]d` in your text. You may
  move them around, and the numbered form (`%[2]s`) lets you reorder them.
  The tests check that every translation uses the same placeholders as
  English.
- **Plurals.** Keys ending in `.one` are used when the count is exactly 1,
  `.other` otherwise.
- **Width.** The connect button has room for 16 columns. Keep the `servers.btn_*` and `servers.nav_*` strings
  short. Key-hint lines (`*.help*`) must fit their box on one line; the
  tests list each limit (`fitLimits` in `i18n_test.go`) and fail on a line
  that would wrap.
- **Key hints** are written `[key] action — [key] action`.
- **Key names** in brackets are keys on the keyboard. Use the names printed
  on keyboards in your language (German writes `[Strg+C]`, French `[Échap]`).
- **Countries** under `[countries]` are keyed by ISO 3166-1 alpha-2 code,
  plus `XK` for Kosovo, which Proton uses. English lists every code.

## How the language is chosen

With `language = "auto"` in `[ui]`, the TUI chooses the first nonempty value
from `LC_ALL`, `LC_MESSAGES` and `LANG`. If that locale is `C`, `C.*`
or `POSIX`, the TUI uses English. Otherwise it tries the colon-separated
`LANGUAGE` list before the chosen locale. English is the fallback.
An explicit choice is stored as `language` in the `[ui]` section of
`/etc/pvpnex/config.toml`.
