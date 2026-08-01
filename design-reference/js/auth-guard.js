// Shared Firebase init + auth/status gate + nav-menu wiring for every
// authenticated RSA Reach page. Every page previously hand-rolled a
// slightly different copy of this; consolidated here so the status gate
// (pending/rejected/suspended -> pending-review.html) is enforced
// identically everywhere. This is UX only — the real gate is server-side
// (Firestore rules require status=='active' for every read/write beyond a
// user's own doc, and every Cloud Function re-checks status itself).

import { initializeApp } from "https://www.gstatic.com/firebasejs/10.14.0/firebase-app.js";
import {
  getAuth, onAuthStateChanged, signInWithPopup, GoogleAuthProvider, signOut,
} from "https://www.gstatic.com/firebasejs/10.14.0/firebase-auth.js";
import { getFirestore, doc, getDoc } from "https://www.gstatic.com/firebasejs/10.14.0/firebase-firestore.js";
import { getFunctions, httpsCallable } from "https://www.gstatic.com/firebasejs/10.14.0/firebase-functions.js";

export const firebaseConfig = {
  projectId: "rsa-reach",
  appId: "1:652071718879:web:fbb9e5c15309fe7277be6a",
  storageBucket: "rsa-reach.firebasestorage.app",
  apiKey: "AIzaSyAD_B0qO-A3UitDmIHBBWPbgw5behzBHCU",
  authDomain: "rsa-reach.firebaseapp.com",
  messagingSenderId: "652071718879",
};

let _app, _auth, _db, _functions;

/** Lazily initializes the Firebase app + SDKs once per page. */
export function initFirebase() {
  if (!_app) {
    _app = initializeApp(firebaseConfig);
    _auth = getAuth(_app);
    _db = getFirestore(_app);
    _functions = getFunctions(_app, "asia-south1"); // matches Cloud Functions region
  }
  return { app: _app, auth: _auth, db: _db, functions: _functions };
}

export function callFn(name, data) {
  const { functions } = initFirebase();
  return httpsCallable(functions, name)(data).then((res) => res.data);
}

export function googleSignIn() {
  const { auth } = initFirebase();
  return signInWithPopup(auth, new GoogleAuthProvider());
}

export function signOutAndRedirect() {
  const { auth } = initFirebase();
  return signOut(auth).then(() => { window.location.href = "index.html"; });
}

const KNOWN_STATUSES = ["pending", "rejected", "suspended", "active"];

/**
 * Single source of truth for "what state is this account in", used by
 * index.html, request-access.html, and pending-review.html so they can't
 * silently drift out of sync with each other. Anything that isn't exactly
 * one of the four real statuses — most commonly an old account created
 * before this schema existed, which has no `status` field at all — comes
 * back as 'unknown' instead of falling through every check and leaving a
 * page stuck with nothing to show.
 */
export function classifyStatus(status) {
  return KNOWN_STATUSES.includes(status) ? status : "unknown";
}

export function routeForRole(role) {
  if (role === "rsamdio") return "rsamdio-console.html";
  if (role === "districtAdmin") return "district-admin.html";
  return "dashboard.html";
}

/**
 * Tries to claim a pre-provisioned role (see rsamdio-console.html's Admins
 * tab / seedInvitation.ts) for the just-signed-in account. Returns
 * `{role}` on success, or null if there's no matching invitation — the
 * normal request-access flow. Call this exactly once, right where a page
 * discovers the signed-in user has no users/{uid} doc yet.
 */
export async function tryClaimInvitation() {
  try {
    return await callFn("claimInvitation", {});
  } catch (err) {
    return null;
  }
}

/**
 * Resolves with `{uid, ...profileFields}` only once the caller is a
 * signed-in, ACTIVE user (optionally further restricted to allowedRoles).
 * Every other state redirects away and the returned promise simply never
 * resolves on this page load — callers don't need an else-branch.
 */
export function requireActiveUser({ allowedRoles } = {}) {
  const { auth, db } = initFirebase();
  return new Promise((resolve) => {
    onAuthStateChanged(auth, async (user) => {
      if (!user) { window.location.href = "index.html"; return; }

      let snap;
      try {
        snap = await getDoc(doc(db, "users", user.uid));
      } catch (err) {
        alert("Could not load your profile: " + err.message);
        return;
      }
      if (!snap.exists()) { window.location.href = "request-access.html"; return; }

      const profile = { uid: user.uid, ...snap.data() };
      if (profile.status !== "active") { window.location.href = "pending-review.html"; return; }
      if (allowedRoles && !allowedRoles.includes(profile.role)) {
        window.location.href = "dashboard.html";
        return;
      }
      resolve(profile);
    });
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

/** Formats a Firestore Timestamp (or plain Date) as a short relative/absolute string for message timestamps. */
export function formatTimestamp(ts) {
  if (!ts) return "";
  const date = typeof ts.toDate === "function" ? ts.toDate() : new Date(ts);
  return date.toLocaleString(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
}

/** mm:ss (or hh:mm:ss once past an hour) countdown string for a topic's expiresAt. */
export function formatCountdown(msRemaining) {
  if (msRemaining <= 0) return "Expired";
  const totalSeconds = Math.floor(msRemaining / 1000);
  const hours = Math.floor(totalSeconds / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const seconds = totalSeconds % 60;
  const pad = (n) => String(n).padStart(2, "0");
  return hours > 0 ? `${hours}:${pad(minutes)}:${pad(seconds)}` : `${minutes}:${pad(seconds)}`;
}
