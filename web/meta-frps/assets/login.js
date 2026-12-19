(() => {
  "use strict";

  const meta = document.querySelector('meta[name="base-path"]');
  const base = meta && meta.content !== "/" ? meta.content : "";
  const apiChallenge = base + "/meta/api/challenge";
  const apiLogin = base + "/meta/api/login";
  const dashboardHome = base + "/";

  const form = document.getElementById("login-form");
  const username = document.getElementById("username");
  const password = document.getElementById("password");
  const challengeBlock = document.getElementById("challenge-block");
  const challengeAnswer = document.getElementById("challenge-answer");
  const challengeQuestion = document.getElementById("challenge-question");
  const turnstileBlock = document.getElementById("turnstile-block");
  const turnstileWidget = document.getElementById("turnstile-widget");
  const submit = document.getElementById("submit");
  const error = document.getElementById("error");

  let challengeId = "";
  let turnstileLoaded = false;

  function showError(message) {
    error.textContent = message;
    error.hidden = false;
  }

  function clearError() {
    error.hidden = true;
    error.textContent = "";
  }

  async function loadChallenge() {
    try {
      const res = await fetch(apiChallenge, { credentials: "same-origin" });
      if (!res.ok) {
        throw new Error("challenge unavailable");
      }
      const data = await res.json();

      if (data.type === "captcha") {
        challengeId = data.challengeId;
        challengeQuestion.textContent = data.question;
        challengeBlock.hidden = false;
      } else if (data.type === "turnstile") {
        turnstileBlock.hidden = false;
        loadTurnstile(data.siteKey);
      }
    } catch (err) {
      showError("Unable to load human verification. Please refresh.");
    }
  }

  function loadTurnstile(siteKey) {
    if (window.turnstile) {
      renderTurnstile(siteKey);
      return;
    }
    const script = document.createElement("script");
    script.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
    script.async = true;
    script.defer = true;
    script.onload = () => renderTurnstile(siteKey);
    script.onerror = () => showError("Unable to load Turnstile. Please refresh.");
    document.body.appendChild(script);
  }

  function renderTurnstile(siteKey) {
    if (turnstileLoaded) {
      return;
    }
    turnstileLoaded = true;
    window.turnstile.render(turnstileWidget, {
      sitekey: siteKey,
      action: "login",
      theme: "dark",
    });
  }

  function getTurnstileToken() {
    if (!turnstileLoaded || !window.turnstile) {
      return "";
    }
    return window.turnstile.getResponse(turnstileWidget) || "";
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearError();

    if (!username.value || !password.value) {
      showError("Username and password are required.");
      return;
    }

    const payload = {
      username: username.value,
      password: password.value,
    };

    if (challengeId) {
      payload.challengeId = challengeId;
      payload.challengeAnswer = challengeAnswer.value || "";
    }
    if (turnstileLoaded) {
      payload.turnstileToken = getTurnstileToken();
      if (!payload.turnstileToken) {
        showError("Please complete the human verification.");
        return;
      }
    }

    submit.disabled = true;
    try {
      const res = await fetch(apiLogin, {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

      let msg = "Sign in failed.";
      try {
        const data = await res.json();
        msg = data.msg || msg;
      } catch (_) {
        /* non-JSON response */
      }

      if (res.ok) {
        window.location.assign(dashboardHome);
        return;
      }

      if (res.status === 401 || res.status === 400) {
        // Re-fetch a fresh challenge because the previous one was consumed.
        challengeId = "";
        challengeBlock.hidden = true;
        if (turnstileLoaded && window.turnstile) {
          window.turnstile.reset(turnstileWidget);
        }
        showError(msg);
        if (!turnstileLoaded) {
          loadChallenge();
        }
        return;
      }

      showError(msg);
    } catch (_) {
      showError("Network error. Please try again.");
    } finally {
      submit.disabled = false;
    }
  });

  loadChallenge();
})();
