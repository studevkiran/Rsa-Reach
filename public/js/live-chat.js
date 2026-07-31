import { supabase, isConfigured } from "./supabase-client.js";

const views = {
  loading: document.getElementById("view-loading"),
  error: document.getElementById("view-error"),
  empty: document.getElementById("view-empty"),
  chat: document.getElementById("view-chat"),
};

function showView(name) {
  for (const key of Object.keys(views)) {
    views[key].hidden = key !== name;
  }
}

function friendlyError(error) {
  if (!error) return "Unexpected error. Please try again.";
  return error.message || "Unexpected error. Please try again.";
}

function showBanner(el, message) {
  if (!message) {
    el.hidden = true;
    el.textContent = "";
    return;
  }
  el.hidden = false;
  el.textContent = message;
}

let session = null;
let currentTopic = null; // { id, title, expires_at, ... }
let topicExpiredLocally = false;
let senderNames = new Map(); // sender_id -> display_name
let renderedMessageIds = new Set();
let messagesChannel = null;
let topicsChannel = null;
let countdownTimer = null;

const feedEl = document.getElementById("chat-feed");
const titleEl = document.getElementById("topic-title");
const countdownEl = document.getElementById("chat-countdown");
const expiredStrip = document.getElementById("expired-strip");
const composerForm = document.getElementById("chat-composer");
const composerInput = document.getElementById("composer-input");
const composerSend = document.getElementById("composer-send");
const composerError = document.getElementById("composer-error");

async function init() {
  showView("loading");

  if (!isConfigured) {
    document.getElementById("error-detail").textContent =
      "Supabase isn't configured for this deployment. Copy public/js/env.example.js to public/js/env.js and fill in your project's URL and anon key.";
    showView("error");
    return;
  }

  try {
    const {
      data: { session: currentSession },
      error,
    } = await supabase.auth.getSession();
    if (error) throw error;

    if (!currentSession) {
      window.location.href = "request-access.html";
      return;
    }
    session = currentSession;

    const { data: profile, error: profileError } = await supabase
      .from("profiles")
      .select("id, status, display_name")
      .eq("id", session.user.id)
      .maybeSingle();
    if (profileError) throw profileError;

    if (!profile || profile.status !== "active") {
      window.location.href = "request-access.html";
      return;
    }

    subscribeToTopicChanges();
    await refreshCurrentTopic({ adopt: true });
  } catch (err) {
    document.getElementById("error-detail").textContent = friendlyError(err);
    showView("error");
  }
}

async function fetchDeterministicLiveTopic() {
  const { data, error } = await supabase
    .from("topics")
    .select("id, title, description, expires_at, approved_at, created_at")
    .eq("status", "live")
    .gt("expires_at", new Date().toISOString())
    .order("approved_at", { ascending: false, nullsFirst: false })
    .order("created_at", { ascending: false })
    .limit(1)
    .maybeSingle();

  if (error) throw error;
  return data;
}

// Re-picks the current topic. While a topic is actively displayed and not
// yet locally expired, we deliberately stick with it even if the query
// would technically prefer a different one — the schema does not enforce
// single-live-topic exclusivity, and switching a screen a user is actively
// reading out from under them would be jarring. See SPEC.md open question.
async function refreshCurrentTopic({ adopt = false } = {}) {
  try {
    const picked = await fetchDeterministicLiveTopic();

    if (!adopt && currentTopic && !topicExpiredLocally) {
      return; // stick with what's showing
    }

    if (!picked) {
      // No live topic found. If we're frozen on an expired topic, stay put
      // (keep the ended banner + transcript) rather than blanking to the
      // generic empty view — the two are meant to read differently.
      if (!currentTopic) {
        showView("empty");
      }
      return;
    }

    if (currentTopic && currentTopic.id === picked.id && !topicExpiredLocally) {
      return; // already showing this one
    }

    await mountTopic(picked);
  } catch (err) {
    document.getElementById("error-detail").textContent = friendlyError(err);
    showView("error");
  }
}

function teardownTopic() {
  if (messagesChannel) {
    supabase.removeChannel(messagesChannel);
    messagesChannel = null;
  }
  if (countdownTimer) {
    clearInterval(countdownTimer);
    countdownTimer = null;
  }
  currentTopic = null;
  topicExpiredLocally = false;
  senderNames = new Map();
  renderedMessageIds = new Set();
  feedEl.innerHTML = "";
}

async function mountTopic(topic) {
  teardownTopic();
  currentTopic = topic;
  showView("chat");
  expiredStrip.hidden = true;
  composerForm.hidden = false;
  composerInput.disabled = false;
  composerSend.disabled = false;
  titleEl.textContent = topic.title;
  showBanner(composerError, null);

  feedEl.innerHTML = '<p class="chat-feed__empty">Loading messages…</p>';

  const [messagesResult, sendersResult] = await Promise.all([
    supabase
      .from("messages")
      .select("id, sender_id, body, created_at")
      .eq("topic_id", topic.id)
      .order("created_at", { ascending: true })
      .limit(200),
    supabase.rpc("get_topic_senders", { p_topic_id: topic.id }),
  ]);

  if (messagesResult.error) throw messagesResult.error;
  if (sendersResult.error) throw sendersResult.error;

  senderNames = new Map((sendersResult.data || []).map((s) => [s.id, s.display_name]));
  renderMessages(messagesResult.data || []);
  startCountdown(topic.expires_at);
  subscribeToMessages(topic.id);
}

function renderMessages(messages) {
  feedEl.innerHTML = "";
  if (messages.length === 0) {
    feedEl.innerHTML = '<p class="chat-feed__empty">No messages yet — be the first to say something.</p>';
    return;
  }
  for (const msg of messages) {
    renderedMessageIds.add(msg.id);
    feedEl.appendChild(buildMessageEl(msg));
  }
  feedEl.scrollTop = feedEl.scrollHeight;
}

// Called both from the sender's own optimistic post and from the Realtime
// echo every subscriber (including the sender) receives for the same row —
// renderedMessageIds dedupes so a message never appears twice regardless of
// which path renders it first.
function appendMessage(msg) {
  if (renderedMessageIds.has(msg.id)) return;
  renderedMessageIds.add(msg.id);
  const wasEmpty = feedEl.querySelector(".chat-feed__empty");
  if (wasEmpty) feedEl.innerHTML = "";
  const nearBottom = feedEl.scrollHeight - feedEl.scrollTop - feedEl.clientHeight < 120;
  feedEl.appendChild(buildMessageEl(msg));
  if (nearBottom) feedEl.scrollTop = feedEl.scrollHeight;
}

function buildMessageEl(msg) {
  const isSelf = msg.sender_id === session.user.id;
  const wrap = document.createElement("div");
  wrap.className = `msg ${isSelf ? "msg--self" : "msg--other"}`;

  if (!isSelf) {
    const authorRow = document.createElement("div");
    authorRow.className = "msg__author-row";
    const author = document.createElement("span");
    author.className = "msg__author";
    author.textContent = senderNames.get(msg.sender_id) || "Member";
    authorRow.appendChild(author);
    wrap.appendChild(authorRow);
  }

  const body = document.createElement("div");
  body.className = "msg__body";
  const text = document.createElement("span");
  text.textContent = msg.body;
  const time = document.createElement("span");
  time.className = "msg__time";
  time.textContent = new Date(msg.created_at).toLocaleTimeString(undefined, {
    hour: "numeric",
    minute: "2-digit",
  });
  body.append(text, time);

  wrap.appendChild(body);
  return wrap;
}

async function ensureSenderName(senderId) {
  if (senderNames.has(senderId) || !currentTopic) return;
  try {
    const { data, error } = await supabase.rpc("get_topic_senders", {
      p_topic_id: currentTopic.id,
    });
    if (error) return;
    senderNames = new Map((data || []).map((s) => [s.id, s.display_name]));
  } catch {
    // best-effort; message still renders with the "Member" fallback
  }
}

function subscribeToMessages(topicId) {
  messagesChannel = supabase
    .channel(`messages-${topicId}`)
    .on(
      "postgres_changes",
      { event: "INSERT", schema: "public", table: "messages", filter: `topic_id=eq.${topicId}` },
      async (payload) => {
        await ensureSenderName(payload.new.sender_id);
        appendMessage(payload.new);
      }
    )
    .subscribe();
}

function subscribeToTopicChanges() {
  topicsChannel = supabase
    .channel("topics-watch")
    .on("postgres_changes", { event: "*", schema: "public", table: "topics" }, () => {
      refreshCurrentTopic();
    })
    .subscribe();
}

function formatRemaining(ms) {
  if (ms <= 0) return "0s";
  const totalSeconds = Math.floor(ms / 1000);
  const h = Math.floor(totalSeconds / 3600);
  const m = Math.floor((totalSeconds % 3600) / 60);
  const s = totalSeconds % 60;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

function startCountdown(expiresAt) {
  const expiryTime = new Date(expiresAt).getTime();

  const tick = () => {
    const remaining = expiryTime - Date.now();
    if (remaining <= 0) {
      countdownEl.textContent = "Ended";
      countdownEl.classList.add("is-ending");
      clearInterval(countdownTimer);
      countdownTimer = null;
      onTopicExpiredLocally();
      return;
    }
    countdownEl.textContent = `Ends in ${formatRemaining(remaining)}`;
    countdownEl.classList.toggle("is-ending", remaining < 5 * 60 * 1000);
  };

  tick();
  countdownTimer = setInterval(tick, 1000);
}

function onTopicExpiredLocally() {
  topicExpiredLocally = true;
  if (messagesChannel) {
    supabase.removeChannel(messagesChannel);
    messagesChannel = null;
  }
  expiredStrip.hidden = false;
  composerForm.hidden = true;
  showBanner(composerError, null);
  // A pure time-based expiry never produces a DB row change, so the
  // topics realtime channel won't tell us on its own — check right away.
  refreshCurrentTopic();
}

document.getElementById("btn-check-new").addEventListener("click", () => {
  refreshCurrentTopic();
});

document.getElementById("btn-retry").addEventListener("click", init);

document.getElementById("btn-signout").addEventListener("click", async () => {
  try {
    await supabase.auth.signOut();
  } finally {
    window.location.href = "request-access.html";
  }
});

composerForm.addEventListener("submit", async (evt) => {
  evt.preventDefault();
  const text = composerInput.value.trim();
  if (!text || !currentTopic || topicExpiredLocally) return;

  showBanner(composerError, null);
  composerSend.disabled = true;

  try {
    const { data, error } = await supabase.rpc("post_message", {
      p_topic_id: currentTopic.id,
      p_body: text,
    });
    if (error) throw error;

    const result = Array.isArray(data) ? data[0] : data;
    if (!result || !result.ok) {
      const reason = result?.reason;
      const message =
        reason === "rate_limited"
          ? "You're posting too quickly. Wait a moment and try again."
          : reason === "blocked_content"
            ? "That message was blocked by moderation."
            : "Your message couldn't be sent. Try again.";
      showBanner(composerError, message);
      return;
    }

    appendMessage({
      id: result.message_id,
      sender_id: session.user.id,
      body: text,
      created_at: new Date().toISOString(),
    });
    composerInput.value = "";
  } catch (err) {
    showBanner(composerError, friendlyError(err));
  } finally {
    composerSend.disabled = false;
  }
});

init();
