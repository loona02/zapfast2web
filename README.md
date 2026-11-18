# zapfast-web

ZapFast's interface as a self-hosted WhatsApp PWA. The whole app, including
E2E decryption, runs in your browser; a Cloudflare Worker on the free plan
only delivers notification metadata (web push, ntfy) while the app is
closed. Single-user: you deploy your own worker, nobody else's.

Status: scaffold. Nothing talks to WhatsApp yet. The worker deploys and
serves a placeholder page.

## Development setup

Requirements: git, Node.js 20 or newer.

    git clone --recurse-submodules https://codefloe.com/Loona/zapfast2web.git
    cd zapfast2web
    ./scripts/apply-patches.sh

Build checks and the local worker:

    cd worker
    npm install
    npm run check
    npx wrangler dev

`npx wrangler dev` serves http://localhost:8787: the placeholder page at
`/` and a 501 JSON reply from `/api/setup`. Stop it with Ctrl-C.

## License

GPL-3.0-or-later, see `LICENSES/`. The vendored zapfast submodule keeps
its own MIT license.
