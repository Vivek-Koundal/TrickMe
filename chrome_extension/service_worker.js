import { providerForHost } from "./ai_domains.mjs";

const REPORT_URL = "http://127.0.0.1:8765/browser-tabs";
const HEARTBEAT_ALARM = "integrityscanner-ai-tab-heartbeat";
let scanTimer;

async function reportOpenAiTabs() {
  const [{ customAiDomains = [] }, tabs] = await Promise.all([
    chrome.storage.local.get({ customAiDomains: [] }),
    chrome.tabs.query({}),
  ]);
  const matches = new Map();

  for (const tab of tabs) {
    if (typeof tab.url !== "string") continue;
    try {
      const { hostname } = new URL(tab.url);
      const match = providerForHost(hostname, customAiDomains);
      if (match) matches.set(`${match.provider}:${match.domain}`, match);
    } catch {
      continue;
    }
  }

  const sites = [...matches.values()];
  try {
    await fetch(REPORT_URL, {
      method: "POST",
      mode: "no-cors",
      headers: { "Content-Type": "text/plain" },
      body: JSON.stringify({ sites }),
    });
  } catch {
    // The local agent may be stopped; the next tab event or heartbeat retries.
  }
}

function scheduleReport() {
  clearTimeout(scanTimer);
  scanTimer = setTimeout(() => {
    void reportOpenAiTabs();
  }, 300);
}

function startHeartbeat() {
  chrome.alarms.create(HEARTBEAT_ALARM, { periodInMinutes: 1 });
  scheduleReport();
}

chrome.runtime.onInstalled.addListener(startHeartbeat);
chrome.runtime.onStartup.addListener(startHeartbeat);
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === HEARTBEAT_ALARM) scheduleReport();
});
chrome.tabs.onCreated.addListener(scheduleReport);
chrome.tabs.onRemoved.addListener(scheduleReport);
chrome.tabs.onActivated.addListener(scheduleReport);
chrome.tabs.onUpdated.addListener((_tabId, changeInfo) => {
  if (changeInfo.url || changeInfo.status === "complete") scheduleReport();
});
chrome.windows.onFocusChanged.addListener(scheduleReport);

startHeartbeat();
