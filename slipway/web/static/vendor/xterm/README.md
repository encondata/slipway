# xterm.js (vendored)

The instance Shell page's terminal. Served from here because Slipway's Content-Security-Policy allows only its
own scripts (`script-src 'self'`).

| File | Package | Path in the package |
|---|---|---|
| `xterm.js` | `@xterm/xterm` 5.5.0 | `lib/xterm.js` |
| `xterm.css` | `@xterm/xterm` 5.5.0 | `css/xterm.css` |
| `addon-fit.js` | `@xterm/addon-fit` 0.10.0 | `lib/addon-fit.js` |

Taken unchanged from the npm registry (`npm pack`), except for the `//# sourceMappingURL=` line, removed because
the source maps aren't shipped. MIT licence: see `LICENSE`.

To upgrade: `npm pack @xterm/xterm@<version> @xterm/addon-fit@<version>`, unpack, copy the three files over these,
remove the source map lines, and update the versions above.
