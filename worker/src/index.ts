// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

import { DurableObject } from "cloudflare:workers";

export interface Env {
  ASSETS: Fetcher;
  PUSH_COMPANION: DurableObjectNamespace;
  PUSH_ALARM_SECONDS: string;
}

export class PushCompanion extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
  }

  async fetch(): Promise<Response> {
    return new Response("push companion not implemented", { status: 501 });
  }
}

const APP_ROUTES = new Set(["/api/setup", "/api/presence-end", "/ws/presence"]);

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (APP_ROUTES.has(new URL(request.url).pathname)) {
      return Response.json({ error: "not implemented" }, { status: 501 });
    }
    return env.ASSETS.fetch(request);
  },
} satisfies ExportedHandler<Env>;
