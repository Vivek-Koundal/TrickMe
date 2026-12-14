import { normalizeDomain } from "./ai_domains.mjs";

const domainsField = document.getElementById("domains");
const status = document.getElementById("status");

const saved = await chrome.storage.local.get({ customAiDomains: [] });
domainsField.value = saved.customAiDomains.join("\n");

document.getElementById("save").addEventListener("click", async () => {
  const entries = domainsField.value.split(/\r?\n/).map((item) => item.trim()).filter(Boolean);
  const domains = [...new Set(entries.map(normalizeDomain))];
  if (domains.includes(null)) {
    status.textContent = "One or more entries are not valid hostnames. Use domains such as example.ai.";
    return;
  }

  await chrome.storage.local.set({ customAiDomains: domains });
  status.textContent = `Saved ${domains.length} custom ${domains.length === 1 ? "domain" : "domains"}.`;
});
