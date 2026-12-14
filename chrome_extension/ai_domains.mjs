const DOMAIN_PATTERN =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

export const AI_SERVICES = [
  { provider: "Gemini", domains: ["gemini.google.com"] },
  { provider: "Google AI Studio", domains: ["aistudio.google.com"] },
  { provider: "NotebookLM", domains: ["notebooklm.google.com"] },
  { provider: "ChatGPT", domains: ["chatgpt.com", "chat.openai.com"] },
  { provider: "Claude", domains: ["claude.ai"] },
  { provider: "Microsoft Copilot", domains: ["copilot.microsoft.com", "copilot.com"] },
  { provider: "Perplexity", domains: ["perplexity.ai"] },
  { provider: "Grok", domains: ["grok.com"] },
  { provider: "DeepSeek", domains: ["deepseek.com"] },
  { provider: "Meta AI", domains: ["meta.ai"] },
  { provider: "Poe", domains: ["poe.com"] },
  { provider: "Mistral Le Chat", domains: ["chat.mistral.ai"] },
  { provider: "You.com", domains: ["you.com"] },
  { provider: "Character.AI", domains: ["character.ai"] },
  { provider: "Phind", domains: ["phind.com"] },
  { provider: "Qwen", domains: ["chat.qwen.ai", "qwen.ai"] },
  { provider: "Kimi", domains: ["kimi.com", "kimi.ai"] },
  { provider: "Z.ai", domains: ["chat.z.ai"] },
  { provider: "Doubao", domains: ["doubao.com"] },
  { provider: "OpenRouter", domains: ["openrouter.ai"] },
  { provider: "Blackbox AI", domains: ["blackbox.ai"] },
  { provider: "Genspark", domains: ["genspark.ai"] },
  { provider: "Manus", domains: ["manus.im"] },
];

export function normalizeDomain(value) {
  if (typeof value !== "string") return null;
  let candidate = value.trim().toLowerCase().replace(/^\*\./, "");
  if (!candidate) return null;

  try {
    if (candidate.includes("://")) candidate = new URL(candidate).hostname;
    else if (/[/?#]/.test(candidate)) return null;
  } catch {
    return null;
  }

  return DOMAIN_PATTERN.test(candidate) ? candidate : null;
}

function isSameOrSubdomain(host, domain) {
  return host === domain || host.endsWith(`.${domain}`);
}

export function providerForHost(hostname, customDomains = []) {
  const host = normalizeDomain(hostname);
  if (!host) return null;

  for (const service of AI_SERVICES) {
    for (const domain of service.domains) {
      if (isSameOrSubdomain(host, domain)) {
        return { provider: service.provider, domain };
      }
    }
  }

  for (const value of customDomains) {
    const domain = normalizeDomain(value);
    if (domain && isSameOrSubdomain(host, domain)) {
      return { provider: "Custom AI site", domain };
    }
  }

  return null;
}
