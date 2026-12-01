# zapfast-web

> [WARNING]
> Shitty readme ahead!

ZapFast's interface as a self-hosted WhatsApp PWA. The whole app, including
E2E decryption, runs in your browser; a Cloudflare Worker on the free plan
only delivers notification metadata (web push, ntfy) while the app is closed.
Single-user: you deploy your own worker, nobody else's.

Status: the app links to WhatsApp for real. The worker serves the app
itself, pairing shows a QR, and text messages, receipts, and history sync
run in the browser over an encrypted archive. Media downloads stream into
a memory cache the page draws from, and the browser's file picker sends
pictures and documents; a reload re-fetches what was shown. The worker
also hosts the push companion: a second linked device that stays online,
keeps only message metadata, and pushes it to ntfy while no browser page
is open. Voice messages and calls stay desktop-only for now, and the
companion links again through the QR in Settings after the worker
recycles it.

The repository ships source only; no build output is tracked. The browser
wasm is built by CI and by the workflows, and a local build needs the steps
below. Prebuilt binaries live exclusively in the GitHub mirror, which exists
to feed the deploy button.

## Deploying without a terminal

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/loona02/zapfast2web)

The button opens Cloudflare's deploy page for the GitHub mirror. The mirror
holds the prebuilt browser wasm, the prebuilt worker bundle and the root
`wrangler.jsonc` the button needs, so no toolchain is installed on your side:
authorize Cloudflare, name your worker, and the page deploys it. Once it
finishes, the printed `workers.dev` URL is your instance: open it and
scan the QR. The first browser profile to open it claims the instance,
see "Linking devices" below. The button form was chosen over the
subdirectory form (`<mirror>/tree/main/worker`) on purpose: with a
subdirectory Cloudflare treats that subdirectory as the repository root,
and this repository's `worker/wrangler.jsonc` reads its assets from
`../web`, which the subdirectory root cannot satisfy.

## Linking devices

The worker is your instance, and its URL is a secret: give it only to
the browser profiles you link, as you would a password. Nothing opens
without a device the instance already trusts, but the URL is what a
stranger would need to start asking.

The first profile to open the URL claims the instance. It creates its
own device key in the browser's IndexedDB and enrolls itself: nothing
is typed and no terminal is needed. From then on the instance keeps a
list of linked devices, eight at the most.

A later profile, or the same one after its storage was wiped, starts as
a newcomer. Its card reads "Link this device" and shows no code until a
linked device opens a window: there, Settings, Devices, Link a device,
Open the window. The newcomer then shows an eight digit code in large
digits, and the linked device's dialog lists it under the name the
newcomer typed. Compare the two codes and press Link on the entry that
matches. The window closes by itself after two minutes, and the dialog
never lists more than three newcomers.

A linked device manages the others from Settings, Devices: the list of
linked devices with an Unlink button on each, and the push companion.
Unlinking a device closes its sockets at once, and its next requests
are refused as soon as the Worker's copy of the list refreshes, within
a minute. The last linked device stays: without one, nothing could
approve a newcomer, and the instance could never be opened again.

If every linked profile is lost anyway (storage wiped, device gone),
the instance is stranded: a redeploy over the same worker keeps its
list, so start over with a fresh worker, deployed under a new name or
after the old one was deleted, and link your devices again.

Push notifications are set in Settings too. Under Devices, "Push
notifications" takes an ntfy URL and a topic, and the companion shows
its WhatsApp QR and link state below, so a recycled companion is
linked again without leaving the page. The target is checked before it
is sent, and it reaches the instance only over the session a linked
device holds.

## Development setup

Requirements: git, Rust 1.91 or newer (`rustup` installs it), the
`wasm32-unknown-unknown` target, `wasm-bindgen-cli` matching the version
pinned in `web/Cargo.lock`, and Node.js 20 or newer.

    git clone --recurse-submodules https://codefloe.com/Loona/zapfast2web.git
    cd zapfast2web
    ./scripts/apply-patches.sh

Clone the repo, then apply the patch series on top of the vendored zapfast
submodule. The script prints `patch series applied` on success, or stops with
a conflict message if the series needs a rebase.

Build the browser wasm before running or deploying anything; the worker
serves `web/` as static assets and the app entry imports `./pkg/zapfast.js`
from it:

    ./scripts/build-wasm.sh

## Building and running the worker

The worker lives in `worker/` and is written in Rust on workers-rs. From that
directory:

    npm install
    npm run check

`check` runs clippy and rustfmt. Expect it to end with no output after
`Finished`, that means the code is clean.

    npm run dev

Builds the wasm bundle and starts a local server at http://localhost:8787.
`/` serves the app, whose first profile claims the instance as above.
The instance routes answer an empty `404` to a caller without a
credential: `/api/setup`, `/ws/presence`, `/ws/relay` and `/api/proxy`
serve the devices the app links, and nothing else. Stop the server
with Ctrl-C.

## Deploying from a terminal

    cd worker
    npx wrangler login
    npm run deploy

`wrangler login` opens a browser to authorize your Cloudflare account once.
`deploy` rebuilds the bundle and pushes it. The command ends by printing the
URL of your worker, something like `https://zapfast-web.<your-subdomain>.workers.dev`.

## License

AGPL-3.0-or-later, see `LICENSES/`. The vendored zapfast submodule keeps
its own MIT license.
