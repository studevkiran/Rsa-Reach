import { supabase, isConfigured } from "./supabase-client.js";

const REDIRECT_URL = `${window.location.origin}/request-access.html`;

const views = {
  loading: document.getElementById("view-loading"),
  error: document.getElementById("view-error"),
  signin: document.getElementById("view-signin"),
  magicSent: document.getElementById("view-magic-sent"),
  requestForm: document.getElementById("view-request-form"),
  status: document.getElementById("view-status"),
  noDistricts: document.getElementById("view-no-districts"),
};

function showView(name) {
  for (const key of Object.keys(views)) {
    views[key].hidden = key !== name;
  }
}

function setFieldError(fieldEl, hasError) {
  fieldEl.classList.toggle("has-error", hasError);
}

function setButtonBusy(btn, busy, busyLabel) {
  btn.disabled = busy;
  if (busy) {
    btn.dataset.originalHtml = btn.innerHTML;
    btn.innerHTML = "";
    const spinner = document.createElement("span");
    spinner.className = "spinner";
    btn.appendChild(spinner);
    const label = document.createElement("span");
    label.textContent = busyLabel;
    btn.appendChild(label);
  } else if (btn.dataset.originalHtml) {
    btn.innerHTML = btn.dataset.originalHtml;
  }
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

function friendlyError(error) {
  if (!error) return "Unexpected error. Please try again.";
  return error.message || "Unexpected error. Please try again.";
}

async function init() {
  showView("loading");

  if (!isConfigured) {
    showBanner(
      document.getElementById("error-detail"),
      "Supabase isn't configured for this deployment. Copy public/js/env.example.js to public/js/env.js and fill in your project's URL and anon key."
    );
    showView("error");
    return;
  }

  try {
    const {
      data: { session },
      error,
    } = await supabase.auth.getSession();
    if (error) throw error;

    if (!session) {
      showView("signin");
      return;
    }

    await loadProfileFlow(session);
  } catch (err) {
    showBanner(document.getElementById("error-detail"), friendlyError(err));
    showView("error");
  }
}

async function loadProfileFlow(session) {
  showView("loading");
  try {
    const { data: profile, error } = await supabase
      .from("profiles")
      .select("*, districts(name)")
      .eq("id", session.user.id)
      .maybeSingle();

    if (error) throw error;

    if (!profile) {
      await showRequestForm(session);
    } else {
      showStatus(profile);
    }
  } catch (err) {
    showBanner(document.getElementById("error-detail"), friendlyError(err));
    showView("error");
  }
}

async function showRequestForm(session) {
  document.getElementById("request-form-email").textContent = session.user.email || "";
  showBanner(document.getElementById("request-error"), null);
  showView("requestForm");

  const select = document.getElementById("input-district");
  const hint = document.getElementById("district-hint");

  try {
    const { data: districts, error } = await supabase
      .from("districts")
      .select("id, name")
      .order("name", { ascending: true });

    if (error) throw error;

    if (!districts || districts.length === 0) {
      showView("noDistricts");
      return;
    }

    for (const district of districts) {
      const opt = document.createElement("option");
      opt.value = district.id;
      opt.textContent = district.name;
      select.appendChild(opt);
    }
    hint.hidden = true;
  } catch (err) {
    hint.textContent = "Couldn't load districts. Refresh to try again.";
  }

  document.getElementById("form-request").onsubmit = async (evt) => {
    evt.preventDefault();
    const nameField = document.getElementById("field-name");
    const districtField = document.getElementById("field-district");
    const nameInput = document.getElementById("input-name");
    const districtInput = document.getElementById("input-district");

    const displayName = nameInput.value.trim();
    const districtId = districtInput.value;

    setFieldError(nameField, displayName.length < 2);
    setFieldError(districtField, !districtId);
    if (displayName.length < 2 || !districtId) return;

    const btn = document.getElementById("btn-request-submit");
    showBanner(document.getElementById("request-error"), null);
    setButtonBusy(btn, true, "Submitting…");

    try {
      const { error } = await supabase.from("profiles").insert({
        id: session.user.id,
        district_id: districtId,
        display_name: displayName,
        email: session.user.email,
        role: "user",
        status: "pending",
      });
      if (error) throw error;

      await loadProfileFlow(session);
    } catch (err) {
      showBanner(document.getElementById("request-error"), friendlyError(err));
    } finally {
      setButtonBusy(btn, false);
    }
  };
}

const ICONS = {
  clock: '<svg fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>',
  check: '<svg fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>',
  x: '<svg fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12"/></svg>',
  noEntry:
    '<svg fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M18.364 18.364A9 9 0 005.636 5.636m12.728 12.728A9 9 0 015.636 5.636m12.728 12.728L5.636 5.636"/></svg>',
};

const STATUS_CONTENT = {
  pending: {
    icon: ICONS.clock,
    iconClass: "pending",
    title: "Request pending",
    body: "Your district admin will review your request shortly. You'll be notified as soon as it's approved.",
    showCta: false,
    showMeta: true,
  },
  active: {
    icon: ICONS.check,
    iconClass: "active",
    title: "You're approved",
    body: "Your account is active. Head to the live chat to join the current conversation.",
    showCta: true,
  },
  rejected: {
    icon: ICONS.x,
    iconClass: "rejected",
    title: "Request not approved",
    body: "Your access request wasn't approved. Contact your district admin if you think this is a mistake.",
    showCta: false,
  },
  suspended: {
    icon: ICONS.noEntry,
    iconClass: "suspended",
    title: "Account suspended",
    body: "Your account has been suspended. Contact your district admin or RSAMDIO for details.",
    showCta: false,
  },
};

function showStatus(profile) {
  const content = STATUS_CONTENT[profile.status] || STATUS_CONTENT.pending;
  const icon = document.getElementById("status-icon");
  icon.innerHTML = content.icon;
  icon.className = `status-icon ${content.iconClass}`;
  document.getElementById("status-title").textContent = content.title;
  document.getElementById("status-body").textContent = content.body;
  const cta = document.getElementById("status-cta");
  cta.hidden = !content.showCta;
  cta.style.display = content.showCta ? "block" : "none";

  const meta = document.getElementById("status-meta");
  if (content.showMeta) {
    document.getElementById("status-meta-district").textContent =
      profile.districts?.name || "—";
    document.getElementById("status-meta-date").textContent = profile.created_at
      ? new Date(profile.created_at).toLocaleString(undefined, {
          dateStyle: "medium",
          timeStyle: "short",
        })
      : "—";
    meta.hidden = false;
  } else {
    meta.hidden = true;
  }

  showView("status");
}

function wireStaticHandlers() {
  document.getElementById("btn-retry").addEventListener("click", init);

  document.getElementById("btn-google").addEventListener("click", async () => {
    const btn = document.getElementById("btn-google");
    showBanner(document.getElementById("signin-error"), null);
    setButtonBusy(btn, true, "Redirecting…");
    try {
      const { error } = await supabase.auth.signInWithOAuth({
        provider: "google",
        options: { redirectTo: REDIRECT_URL },
      });
      if (error) throw error;
    } catch (err) {
      showBanner(document.getElementById("signin-error"), friendlyError(err));
      setButtonBusy(btn, false);
    }
  });

  document.getElementById("form-email").addEventListener("submit", async (evt) => {
    evt.preventDefault();
    const field = document.getElementById("field-email");
    const input = document.getElementById("input-email");
    const email = input.value.trim();
    const valid = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
    setFieldError(field, !valid);
    if (!valid) return;

    const btn = document.getElementById("btn-email-submit");
    showBanner(document.getElementById("signin-error"), null);
    setButtonBusy(btn, true, "Sending…");

    try {
      const { error } = await supabase.auth.signInWithOtp({
        email,
        options: { emailRedirectTo: REDIRECT_URL },
      });
      if (error) throw error;
      document.getElementById("magic-sent-email").textContent = email;
      showView("magicSent");
    } catch (err) {
      showBanner(document.getElementById("signin-error"), friendlyError(err));
    } finally {
      setButtonBusy(btn, false);
    }
  });

  document.getElementById("btn-back-to-signin").addEventListener("click", () => {
    showView("signin");
  });

  const signOut = async () => {
    try {
      await supabase.auth.signOut();
    } finally {
      showView("signin");
    }
  };
  document.getElementById("btn-signout-1").addEventListener("click", signOut);
  document.getElementById("btn-signout-2").addEventListener("click", signOut);
  document.getElementById("btn-signout-3").addEventListener("click", signOut);
}

if (isConfigured) {
  wireStaticHandlers();
  supabase.auth.onAuthStateChange((event, session) => {
    if (event === "SIGNED_IN" && session) {
      loadProfileFlow(session);
    } else if (event === "SIGNED_OUT") {
      showView("signin");
    }
  });
}

init();
