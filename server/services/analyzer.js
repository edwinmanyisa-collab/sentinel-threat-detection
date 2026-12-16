import { config } from "../config.js";

const suspiciousTokens = ["login", "verify", "secure", "account", "wallet", "password", "update", "confirm"];

function normalizeTarget(target) {
  if (/[\s]/.test(target)) return null;
  try {
    const url = new URL(target.includes("://") ? target : `https://${target}`);
    return { hostname: url.hostname.toLowerCase(), pathname: url.pathname.toLowerCase(), protocol: url.protocol };
  } catch {
    return null;
  }
}

function heuristicAnalysis(target) {
  const parsed = normalizeTarget(target);
  if (!parsed) {
    return { label: "Invalid indicator", severity: "low", confidence: 35, explanation: "The supplied value could not be parsed as a URL or domain.", indicators: ["Malformed URL"], score: 0 };
  }

  const indicators = [];
  let score = 0;
  if (parsed.protocol !== "https:") { indicators.push("Unencrypted HTTP"); score += 24; }
  if (parsed.hostname.includes("-")) { indicators.push("Deceptive subdomain"); score += 18; }
  if (parsed.hostname.split(".").length > 4) { indicators.push("Excessive subdomains"); score += 16; }
  if (parsed.hostname.length > 35) { indicators.push("Long domain"); score += 10; }
  if (/\d{1,3}(?:\.\d{1,3}){3}/.test(parsed.hostname)) { indicators.push("IP address host"); score += 20; }
  const tokenHits = suspiciousTokens.filter((token) => `${parsed.hostname}${parsed.pathname}`.includes(token));
  if (tokenHits.length >= 2) { indicators.push("Credential-themed terms"); score += 32; }
  if (parsed.hostname.includes("xn--")) { indicators.push("Punycode hostname"); score += 22; }
  if (parsed.pathname.length > 90) { indicators.push("Unusually long path"); score += 8; }
  if (!indicators.length) indicators.push("No common phishing signals");

  const normalizedScore = Math.min(score, 100);
  const severity = normalizedScore >= 70 ? "critical" : normalizedScore >= 45 ? "high" : normalizedScore >= 20 ? "medium" : "low";
  return {
    label: normalizedScore >= 45 ? "Suspicious indicator" : "Likely benign indicator",
    severity,
    confidence: Math.max(38, Math.min(96, 52 + normalizedScore / 2)),
    explanation: normalizedScore >= 45
      ? "The indicator contains multiple patterns commonly associated with phishing or deceptive infrastructure. Verify ownership and reputation before interacting."
      : "No strong malicious patterns were found, but this is a heuristic assessment and not a guarantee of safety.",
    indicators,
    score: normalizedScore,
  };
}

async function huggingFaceAnalysis(target) {
  if (!config.hfToken) return null;
  const response = await fetch(`https://router.huggingface.co/hf-inference/models/${config.hfClassificationModel}`, {
    method: "POST",
    headers: { Authorization: `Bearer ${config.hfToken}`, "Content-Type": "application/json" },
    body: JSON.stringify({ inputs: target }),
  });
  if (!response.ok) throw new Error(`Hugging Face classification failed (${response.status}).`);
  const result = await response.json();
  const predictions = Array.isArray(result) ? result[0] : result;
  if (!Array.isArray(predictions)) return null;
  const top = [...predictions].sort((left, right) => right.score - left.score)[0];
  if (!top) return null;
  const malicious = /phish|malicious|suspicious|bad|attack/i.test(top.label);
  return { modelLabel: top.label, modelConfidence: Math.round(top.score * 100), malicious };
}

export async function analyzeIndicator(target) {
  const heuristic = heuristicAnalysis(target);
  const model = await huggingFaceAnalysis(target);
  if (!model) return heuristic;
  const modelScore = model.malicious ? model.modelConfidence : 100 - model.modelConfidence;
  const combinedScore = Math.round(heuristic.score * 0.6 + modelScore * 0.4);
  const severity = combinedScore >= 70 ? "critical" : combinedScore >= 45 ? "high" : combinedScore >= 20 ? "medium" : "low";
  return {
    label: model.malicious ? "Suspicious indicator" : "Likely benign indicator",
    severity,
    confidence: Math.round((heuristic.confidence + model.modelConfidence) / 2),
    explanation: `${heuristic.explanation} The Hugging Face model classified it as ${model.modelLabel}.`,
    indicators: [...heuristic.indicators, `Model: ${model.modelLabel}`],
    score: combinedScore,
  };
}
