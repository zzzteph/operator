/**
 * List prices for the models the presets suggest, so the spend meter shows dollars without
 * anyone typing a price in. A price set on a profile always wins over these.
 *
 * USD per 1M tokens: input (cache miss), output, and cached input (cache hit). Looked up
 * by the endpoint's host, because one model id can cost differently on a provider's China
 * and international endpoints. China endpoints bill in yuan; those are the yuan list
 * prices converted at CNY_PER_USD, so they are close, not exact.
 *
 * Checked against the providers' own price pages in December 2026. Providers change
 * prices and retire models often: when a number here is wrong, set the price on the
 * profile (or fix it here).
 */
import type { Price } from "./store.ts";

export const PRICES_AS_OF = "December 2026";
export const CNY_PER_USD = 6.7;

const usd = (input: number, output: number, cacheRead?: number): Price =>
  ({ input, output, ...(cacheRead != null ? { cacheRead } : {}) });
const round = (x: number) => Number(x.toPrecision(3));
const cny = (input: number, output: number, cacheRead?: number): Price =>
  usd(round(input / CNY_PER_USD), round(output / CNY_PER_USD), cacheRead != null ? round(cacheRead / CNY_PER_USD) : undefined);

// Alibaba bills an implicit context-cache hit at 20% of the input price.
const qwenUsd = (input: number, output: number) => usd(input, output, round(input * 0.2));
const qwenCny = (input: number, output: number) => cny(input, output, input * 0.2);

export const LIST_PRICES: Record<string, { label: string; note?: string; models: Record<string, Price> }> = {
  // api-docs.deepseek.com, Models & Pricing. Peak rate; off-peak is half, so real spend can be lower.
  "api.deepseek.com": { label: "DeepSeek", note: "peak rate; off-peak hours cost half", models: {
    "deepseek-flash": usd(0.30, 1.20, 0.006),
    "deepseek-v4-pro": usd(1.32, 3.96, 0.044),
  } },
  // Model Studio, International (Singapore). Lowest input tier (up to 256K tokens), non-thinking output.
  "dashscope-intl.aliyuncs.com": { label: "Qwen (International)", note: "first tier, up to 256K input tokens", models: {
    "qwen-max": qwenUsd(1.60, 6.40),
    "qwen-plus": qwenUsd(0.40, 1.20),
    "qwen-flash": qwenUsd(0.05, 0.40),
    "qwen3.8-max": qwenUsd(2.00, 6.00),
    "qwen3.7-plus": qwenUsd(0.40, 1.60),
    "qwen3.8-flash": qwenUsd(0.15, 0.47),
  } },
  // 百炼 (Beijing), yuan. Lowest input tier. qwen3.8-max's cache hit is listed at ¥1.5; qwen3.7-plus at its current 20% discount.
  "dashscope.aliyuncs.com": { label: "Qwen (China)", note: "yuan list price, first input tier", models: {
    "qwen-max": qwenCny(2.4, 9.6),
    "qwen-plus": qwenCny(0.8, 2.0),
    "qwen-flash": qwenCny(0.15, 1.5),
    "qwen3.8-max": cny(12, 36, 1.5),
    "qwen3.7-plus": qwenCny(1.6, 6.4),
    "qwen3.8-flash": qwenCny(0.8, 2.7),
  } },
  // docs.z.ai, Pricing.
  "api.z.ai": { label: "Z.ai", models: {
    "glm-5.4": usd(1.40, 4.40, 0.26),
    "glm-5.3": usd(1.40, 4.40, 0.26),
    "glm-5.2": usd(1.40, 4.40, 0.26),
    "glm-5.3-flash": usd(0.15, 0.50, 0.03),
    "glm-5.3-flashx": usd(0.37, 1.25, 0.075),
  } },
  // docs.bigmodel.cn, API 定价, yuan. FlashX has no yuan price we could confirm, so it has none here.
  "open.bigmodel.cn": { label: "BigModel", note: "yuan list price", models: {
    "glm-5.4": cny(8, 28, 2),
    "glm-5.3": cny(8, 28, 2),
    "glm-5.2": cny(8, 28, 2),
    "glm-5.3-flash": cny(0.8, 2.8, 0.23),
  } },
  // platform.moonshot.ai, pricing.
  "api.moonshot.ai": { label: "Moonshot", models: {
    "kimi-k3.1-pro": usd(2.00, 10.00, 0.20),
    "kimi-k3.1-pro-highspeed": usd(4.00, 20.00, 0.20),
    "kimi-k3": usd(3.00, 15.00, 0.30),
  } },
  // platform.moonshot.cn, 模型推理价格说明, yuan.
  "api.moonshot.cn": { label: "Moonshot (China)", note: "yuan list price", models: {
    "kimi-k3.1-pro": cny(13, 68, 1.3),
    "kimi-k3.1-pro-highspeed": cny(26, 136, 1.3),
    "kimi-k3": cny(20, 100, 2),
  } },
  // Amazon Bedrock, OpenAI-compatible endpoint. Reached under any region host
  // (bedrock-runtime.<region>.amazonaws.com, bedrock-mantle.<region>.api.aws), so the host is
  // normalised to "bedrock" below, and the model to its core (geo/provider prefix and version
  // suffix stripped), so us./eu./global./…-v1:0 forms all resolve. These are the Global
  // cross-region rates (they match Anthropic's own list); geographic profiles (us./eu./apac.)
  // run about 10% more. Cache read is ~10% of input.
  bedrock: { label: "Bedrock (Claude)", note: "Global rate; geographic profiles ~10% more", models: {
    "claude-opus-5-5": usd(4, 20, 0.4),
    "claude-sonnet-5-5": usd(2, 10, 0.2),
    "claude-haiku-5-5": usd(0.10, 0.50, 0.01),
    "claude-sonnet-4-6": usd(3, 15, 0.3),
    "claude-haiku-4-5": usd(1, 5, 0.10),
  } },
};

function hostOf(baseUrl: string): string {
  try { return new URL(baseUrl).hostname.toLowerCase(); } catch { return ""; }
}

/** Collapse a provider's many hosts to one price-table key. Bedrock's host carries the region. */
export function priceHostKey(host: string): string {
  if (/^bedrock-(runtime|mantle)\./.test(host) && /\.amazonaws\.com$|\.api\.aws$/.test(host)) return "bedrock";
  return host;
}

/** Bedrock model → its core name (strip geo/provider prefix and version suffix) for price lookup. */
export function bedrockModelKey(model: string): string {
  return model.trim().toLowerCase()
    .replace(/^(us|eu|apac|us-gov|global)\./, "")  // cross-region / geographic prefix
    .replace(/^anthropic\./, "")                    // provider prefix
    .replace(/:\d+$/, "").replace(/-v\d+$/, "").replace(/-\d{8}$/, ""); // -20250929-v1:0
}

/** The list price for a model on an endpoint, or null when we don't know it. */
export function listPrice(baseUrl: string, model: string): Price | null {
  const key = priceHostKey(hostOf(baseUrl));
  const table = LIST_PRICES[key];
  if (!table) return null;
  const m = key === "bedrock" ? bedrockModelKey(model) : model.trim().toLowerCase();
  return table.models[m] ?? null;
}
