export async function sendChat(message, history = []) {
  const response = await fetch("/api/chat", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ message, history }),
  });

  const payload = await response.json();
  if (!response.ok) {
    throw new Error(payload.error || "The chat service is unavailable.");
  }
  return payload;
}
