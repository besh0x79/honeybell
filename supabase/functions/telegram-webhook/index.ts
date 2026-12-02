import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const supabase = createClient(
  Deno.env.get("SUPABASE_URL")!,
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
);
const BOT_TOKEN = Deno.env.get("TELEGRAM_BOT_TOKEN");
const SECRET = Deno.env.get("TELEGRAM_WEBHOOK_SECRET");

async function reply(chatId: string, text: string) {
  if (!BOT_TOKEN) return;
  const res = await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/sendMessage`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ chat_id: chatId, text }),
  });
  if (!res.ok) console.error("reply failed:", res.status, await res.text());
}

const ok = () => new Response("ok");

Deno.serve(async (req) => {
  // Only Telegram knows this secret (set when registering the webhook)
  if (req.method !== "POST" || !SECRET || req.headers.get("x-telegram-bot-api-secret-token") !== SECRET) {
    return new Response("unauthorized", { status: 401 });
  }

  const update = await req.json().catch(() => null);
  const msg = update?.message;
  if (!msg?.text || msg.chat?.type !== "private") return ok();

  const chatId = String(msg.chat.id);
  const [cmd, arg] = msg.text.trim().split(/\s+/);

  if (cmd === "/start" && arg && /^[a-f0-9]{32}$/.test(arg)) {
    const { data: row } = await supabase
      .from("telegram_link_codes").select("user_id, expires_at").eq("code", arg).maybeSingle();

    if (!row || new Date(row.expires_at) < new Date()) {
      await reply(chatId, "This link has expired. Open HoneyBell, go to Settings, and press Connect Telegram again.");
      return ok();
    }

    const { error } = await supabase.from("alert_settings").upsert(
      { user_id: row.user_id, telegram_chat_id: chatId, updated_at: new Date().toISOString() },
      { onConflict: "user_id" },
    );
    if (error) {
      console.error("link failed:", error.message);
      await reply(chatId, "Something went wrong while connecting. Please try again.");
      return ok();
    }

    await supabase.from("telegram_link_codes").delete().eq("code", arg); // one-time use
    await reply(chatId, "🍯🔔 Connected! HoneyBell alerts will arrive here.\nSend /stop any time to disconnect.");
    return ok();
  }

  if (cmd === "/stop") {
    await supabase.from("alert_settings").update({ telegram_chat_id: null }).eq("telegram_chat_id", chatId);
    await reply(chatId, "Disconnected. You will no longer get HoneyBell alerts here.");
    return ok();
  }

  if (cmd === "/start") {
    await reply(chatId, "Hi! To connect this chat, open HoneyBell, go to Settings, and press Connect Telegram.");
  }
  return ok();
});
