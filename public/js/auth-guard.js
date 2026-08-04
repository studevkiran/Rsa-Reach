// Shared Supabase auth/status gate + nav-menu wiring for every RSA Reach
// page — the Supabase equivalent of design-reference/js/auth-guard.js.
// Google OAuth is the only sign-in method (no magic link / email+password).
//
// Dropped from the original: tryClaimInvitation() / pre-provisioned role
// invitations. There is no invitations table or first-login hook in this
// schema — RSAMDIO promotes an existing profile (found by email) instead
// of pre-granting a role to an email that hasn't signed in yet.

import { supabase, isConfigured } from "./supabase-client.js";

export { supabase, isConfigured };

const KNOWN_STATUSES = ["pending", "rejected", "suspended", "active"];

/**
 * Single source of truth for "what state is this account in", used by
 * index.html, request-access.html, and pending-review.html so they can't
 * drift out of sync. Anything that isn't exactly one of the four real
 * statuses comes back as 'unknown' instead of leaving a page stuck with
 * nothing to show.
 */
export function classifyStatus(status) {
  return KNOWN_STATUSES.includes(status) ? status : "unknown";
}

export function routeForRole(role) {
  if (role === "rsamdio") return "rsamdio-console.html";
  if (role === "district_admin") return "district-admin.html";
  return "live-chat.html"; // post-login landing for a plain user — see SPEC.md
}

export function googleSignIn() {
  return supabase.auth.signInWithOAuth({
    provider: "google",
    options: { redirectTo: `${window.location.origin}/index.html` },
  });
}

export async function signOutAndRedirect() {
  await supabase.auth.signOut();
  window.location.href = "index.html";
}

/** Fetches the caller's own profile row (with district name joined), or null if none exists yet. */
export async function fetchOwnProfile(userId) {
  const { data, error } = await supabase
    .from("profiles")
    .select("*, districts(name)")
    .eq("id", userId)
    .maybeSingle();
  if (error) throw error;
  return data;
}

/**
 * Resolves with `{...profileFields, session}` only once the caller is a
 * signed-in, ACTIVE user (optionally further restricted to allowedRoles).
 * Every other state redirects away and the returned promise simply never
 * resolves on this page load — callers don't need an else-branch.
 */
export function requireActiveUser({ allowedRoles } = {}) {
  return new Promise((resolve) => {
    (async () => {
      const {
        data: { session },
      } = await supabase.auth.getSession();

      if (!session) {
        window.location.href = "index.html";
        return;
      }

      let profile;
      try {
        profile = await fetchOwnProfile(session.user.id);
      } catch (err) {
        alert("Could not load your profile: " + err.message);
        return;
      }

      if (!profile) {
        window.location.href = "request-access.html";
        return;
      }
      if (profile.status !== "active") {
        window.location.href = "pending-review.html";
        return;
      }
      if (allowedRoles && !allowedRoles.includes(profile.role)) {
        window.location.href = routeForRole(profile.role);
        return;
      }

      resolve({ ...profile, session });
    })();
  });
}

/** Wires the standard top-right avatar dropdown (open/close/outside-click/sign-out) shared by every page. */
export function wireAccountMenu({ buttonId = "account-btn", menuId = "account-menu", signoutId = "signout-btn" } = {}) {
  const btn = document.getElementById(buttonId);
  const menu = document.getElementById(menuId);
  if (!btn || !menu) return;
  btn.addEventListener("click", () => menu.classList.toggle("hidden"));
  document.addEventListener("click", (e) => {
    if (!e.target.closest(`#${buttonId}`) && !e.target.closest(`#${menuId}`)) {
      menu.classList.add("hidden");
    }
  });
  const signoutBtn = document.getElementById(signoutId);
  if (signoutBtn) signoutBtn.addEventListener("click", signOutAndRedirect);
}

/**
 * Reveals and points the shared #console-link account-menu item at the
 * caller's console (rsamdio-console.html / district-admin.html), for the
 * two admin roles — stays hidden for a plain 'user'. Lets every
 * member-facing page's account menu offer a way back to the console an
 * admin came from, instead of stranding them in the member experience.
 */
export function wireConsoleLink(role) {
  const el = document.getElementById("console-link");
  if (!el || role === "user") return;
  el.href = routeForRole(role);
  el.classList.remove("hidden");
}

/** Formats an ISO timestamp string as a short absolute string for message/log timestamps. */
export function formatTimestamp(ts) {
  if (!ts) return "";
  return new Date(ts).toLocaleString(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
}

/** mm:ss (or hh:mm:ss once past an hour) countdown string for a topic's expires_at. */
export function formatCountdown(msRemaining) {
  if (msRemaining <= 0) return "Expired";
  const totalSeconds = Math.floor(msRemaining / 1000);
  const hours = Math.floor(totalSeconds / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const seconds = totalSeconds % 60;
  const pad = (n) => String(n).padStart(2, "0");
  return hours > 0 ? `${hours}:${pad(minutes)}:${pad(seconds)}` : `${minutes}:${pad(seconds)}`;
}

/** Google's live avatar/display name from the OAuth session — never persisted in `profiles`. */
export function googleProfileFromSession(session) {
  const meta = session?.user?.user_metadata || {};
  return {
    photoURL: meta.avatar_url || meta.picture || "",
    displayName: meta.full_name || meta.name || "",
  };
}
