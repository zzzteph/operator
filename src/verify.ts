/**
 * verify — confirm a model profile actually works before it's used: one tiny
 * OpenAI-compatible chat request (max_tokens: 1) against the given endpoint, key
 * and model. Used when a profile is saved (gate activation) and again right before
 * a session starts (catch a key that has since been revoked). Never logs the key.
 */
export interface VerifyResult { ok: boolean; detail?: string; error?: string; status?: number; }

function joinUrl(base: string, path: string): string {
  return base.replace(/\/+$/, "") + path;
}

export async function verifyProvider(
  opts: { baseUrl: string; apiKey: string; model: string; timeoutMs?: number },
): Promise<VerifyResult> {
  const { baseUrl, apiKey, model } = opts;
  if (!baseUrl || !/^https?:\/\//i.test(baseUrl)) return { ok: false, error: "base URL must start with http(s)://" };
  if (!model) return { ok: false, error: "model is required" };
  if (!apiKey) return { ok: false, error: "API key is required" };

  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), opts.timeoutMs ?? 20000);
  try {
    const res = await fetch(joinUrl(baseUrl, "/chat/completions"), {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${apiKey}` },
      body: JSON.stringify({ model, messages: [{ role: "user", content: "ping" }], max_tokens: 1, stream: false }),
      signal: ctrl.signal,
    });
    if (res.ok) {
      // some gateways 200 with an error body; a parseable chat/completion shape is enough
      const j = await res.json().catch(() => null) as any;
      if (j && (j.choices || j.id || j.model)) return { ok: true, detail: `reached ${model}`, status: res.status };
      return { ok: true, detail: `endpoint answered (${res.status})`, status: res.status };
    }
    const body = (await res.text().catch(() => "")).slice(0, 300);
    const hint = res.status === 401 || res.status === 403 ? "check the API key"
      : res.status === 404 ? "check the base URL / model"
      : res.status === 429 ? "rate limited — key works but is throttled"
      : "";
    return { ok: false, status: res.status, error: `${res.status} ${res.statusText}${hint ? ` (${hint})` : ""}${body ? `: ${body}` : ""}` };
  } catch (e: any) {
    const msg = e?.name === "AbortError" ? "timed out reaching the endpoint" : String(e?.message ?? e);
    return { ok: false, error: msg };
  } finally {
    clearTimeout(t);
  }
}

/**
 * Ask an OpenAI-compatible endpoint which models this key can use (GET /models).
 * Providers rename and retire models every few months, so this is the up-to-date
 * list; the presets in the UI are only a starting point. Never logs the key.
 */
export async function listModels(
  opts: { baseUrl: string; apiKey: string; timeoutMs?: number },
): Promise<{ ok: boolean; models?: string[]; error?: string }> {
  const { baseUrl, apiKey } = opts;
  if (!baseUrl || !/^https?:\/\//i.test(baseUrl)) return { ok: false, error: "base URL must start with http(s)://" };
  if (!apiKey) return { ok: false, error: "API key is required" };
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), opts.timeoutMs ?? 15000);
  try {
    const res = await fetch(joinUrl(baseUrl, "/models"), {
      headers: { authorization: `Bearer ${apiKey}` }, signal: ctrl.signal,
    });
    if (!res.ok) {
      const hint = res.status === 401 || res.status === 403 ? " (check the API key)"
        : res.status === 404 ? " (this endpoint has no model list; type the model name)" : "";
      return { ok: false, error: `${res.status} ${res.statusText}${hint}` };
    }
    const j = await res.json().catch(() => null) as any;
    const rows: any[] = Array.isArray(j?.data) ? j.data : Array.isArray(j?.models) ? j.models : Array.isArray(j) ? j : [];
    const ids = [...new Set(rows.map((m) => (typeof m === "string" ? m : m?.id ?? m?.name)).filter((x): x is string => typeof x === "string" && !!x))];
    if (!ids.length) return { ok: false, error: "the endpoint answered but listed no models" };
    return { ok: true, models: ids.sort().slice(0, 1000) };
  } catch (e: any) {
    return { ok: false, error: e?.name === "AbortError" ? "timed out reaching the endpoint" : String(e?.message ?? e) };
  } finally {
    clearTimeout(t);
  }
}
