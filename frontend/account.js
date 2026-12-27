/* Kiosk-MAV accounts (2.17), loaded after app.js: two-step sign-in with recovery codes, the Users page, and what the
 * sign-in page says when the organisation's single sign-on fails. Server side: backend/app/auth/. */
"use strict";

/* The machine this page belongs to, in a sentence: the same screens run on a kiosk, the console and the file check server. */
const HERE = () => (isCentral() ? L("کنسول", "console") : isMav() ? L("سرور", "server") : L("کیوسک", "kiosk"));

/* ------------------------------------------------------------------------------------- single sign-on that failed */
const SSO_ERRORS = () => ({
  off: L("ورود یکپارچه (SSO) روی این دستگاه خاموش است؛ با حساب دیگری وارد شوید یا به مدیر سیستم خبر دهید.", "Single sign-on is off here; use another account or tell your administrator."),
  unreachable: L("سرور ورود یکپارچه (SSO) جواب نداد. کمی بعد دوباره امتحان کنید؛ اگر ادامه داشت، شبکه دستگاه یا تنظیم SSO باید بررسی شود.", "The single sign-on server did not answer. Try again shortly; if it continues, check this device's network and the SSO settings."),
  cancelled: L("ورود در صفحه سازمان لغو شد. برای ورود، دوباره دکمه‌اش را بزنید.", "The sign-in was cancelled on the organisation's page. Press its button again to sign in."),
  failed: L("ورود یکپارچه (SSO) کامل نشد. دوباره امتحان کنید؛ اگر باز هم نشد، مدیر سیستم علتش را در «رویدادهای سیستم» می‌بیند.", "Single sign-on was not completed. Try again; if it fails again, the administrator finds the reason under “System events”."),
  role: L("حساب شما شناخته شد ولی نقشی برایش تعریف نشده است؛ مدیر سیستم باید گروه شما را به یک نقش وصل کند.", "Your account is known but has no role here; the administrator has to connect your group to a role."),
  setup: L("راه‌اندازی هنوز تمام نشده است و فعلاً فقط مدیر می‌تواند وارد شود.", "The first setup is not finished; only an administrator can sign in for now."),
  kiosk_only: L("کاربران فقط روی صفحه خود کیوسک می‌توانند وارد شوند، نه از راه شبکه.", "Users can sign in only at the kiosk's own screen, not over the network."),
  network: L("مدیرها از این رایانه یا شبکه اجازه ورود ندارند؛ از شبکه مدیریت وارد شوید.", "Administrators may not sign in from this computer or network; use the management network."),
});
function ssoError(code) { return SSO_ERRORS()[code] || SSO_ERRORS().failed; }

/* ------------------------------------------------------------------------------------- recovery codes */
/* Shown once. The sheet closes only after the person says the codes are kept somewhere. */
function showRecoveryCodes(codes, after) {
  const onKiosk = OWN_SCREEN;
  const s = sheet({
    title: L("کدهای بازیابی شما", "Your recovery codes"), closable: false,
    body: `<p class="muted">${L("اگر گوشی‌تان گم شود یا عوض شود، با یکی از این کدها وارد می‌شوید. هر کد فقط یک بار کار می‌کند و این فهرست دیگر نشان داده نمی‌شود.", "If your phone is lost or replaced, one of these codes signs you in. Each works once, and this list is not shown again.")}</p>
      <ol class="codes ltr" id="rc-list">${codes.map((c) => `<li class="mono">${esc(c)}</li>`).join("")}</ol>
      ${onKiosk ? `<p class="small muted">${L("همین حالا روی کاغذ بنویسید و جای امنی نگه دارید.", "Write them down now and keep the paper somewhere safe.")}</p>`
      : `<div class="row wrap"><button type="button" class="btn btn-secondary btn-sm" id="rc-save">${ic("download", "ic-sm")}<span>${L("ذخیره در فایل", "Save to a file")}</span></button><button type="button" class="btn btn-secondary btn-sm" id="rc-copy">${ic("file-text", "ic-sm")}<span>${L("کپی", "Copy")}</span></button></div>`}
      <div class="group" style="margin-top:12px">${toggleRow("rc-ok", L("کدها را جای امنی نگه داشتم", "I have kept the codes somewhere safe"), "", false)}</div>`,
    foot: `<button type="button" class="btn btn-primary" id="rc-done" disabled>${L("تمام", "Done")}</button>`,
  });
  const text = `Kiosk-MAV · ${S.siteName}\n${S.user?.username || ""}\n\n${codes.join("\n")}\n`;
  $("#rc-save", s.el)?.addEventListener("click", () => {
    saveBlob(new Blob([text], { type: "text/plain" }), "kiosk-mav-recovery-codes.txt");
  });
  $("#rc-copy", s.el)?.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(text); toast(L("کپی شد.", "Copied."), "ok"); } catch { toast(L("مرورگر اجازه کپی نداد؛ کدها را با موس انتخاب کنید.", "The browser did not allow copying; select the codes with the mouse."), "warn"); }
  });
  $("#rc-ok", s.el).addEventListener("change", (e) => { $("#rc-done", s.el).disabled = !e.target.checked; });
  $("#rc-done", s.el).addEventListener("click", () => { s.closable = true; s.close(); if (after) after(); });
}

/* Two-step sign-in that is already on: new recovery codes, or off (for a new phone). Both need a code. */
function twoStepSheet() {
  const left = S.user.recovery_codes_left ?? 0;
  const s = sheet({
    title: L("ورود دومرحله‌ای روشن است", "Two-step sign-in is on"),
    body: `<div class="banner ${left < 3 ? "warn" : "ok"}">${ic(left < 3 ? "alert" : "check-circle")}<div class="b-body"><div class="b-text">${left ? L(`${num(left)} کد بازیابی استفاده‌نشده دارید.`, `You have ${left} unused recovery code(s).`) : L("هیچ کد بازیابی ندارید. همین حالا کد تازه بسازید تا با گم شدن گوشی بیرون نمانید.", "You have no recovery codes. Make new ones now, so losing your phone does not lock you out.")}</div></div></div>
      <p class="muted small" style="margin-top:12px">${L("برای هر دو کار زیر، کد ۶ رقمی گوشی یا یک کد بازیابی لازم است. اگر گوشی‌تان را عوض کرده‌اید، اول خاموش و بعد روی گوشی تازه روشن کنید.", "Both actions below need the 6-digit code or a recovery code. With a new phone: turn it off first, then on again with the new phone.")}</p>
      ${field(L("کد", "Code"), `<input class="input input-lg ltr" id="ts-code" maxlength="20" autocomplete="one-time-code" autocapitalize="none" spellcheck="false" />`)}
      <div class="missing-line hidden" id="ts-err" role="alert"></div>`,
    foot: `<button type="button" class="btn btn-danger-text" data-ts="disable">${L("خاموش کردن", "Turn off")}</button><button type="button" class="btn btn-primary" data-ts="recovery-codes">${ic("refresh")}<span>${L("ساختن کدهای بازیابی تازه", "Make new recovery codes")}</span></button>`,
  });
  $$("[data-ts]", s.el).forEach((b) => b.addEventListener("click", () => busy(b, L("در حال بررسی…", "Checking…"), async () => {
    const err = $("#ts-err", s.el); const code = val("ts-code").trim();
    if (!code) { err.textContent = L("کد را بنویسید.", "Type the code."); err.classList.remove("hidden"); return; }
    try {
      const r = await api(`/api/auth/totp/${b.dataset.ts}`, { method: "POST", json: { code } });
      s.close();
      if (b.dataset.ts === "disable") { S.user.totp_enabled = false; S.user.recovery_codes_left = null; toast(L("ورود دومرحله‌ای خاموش شد.", "Two-step sign-in is off."), "ok"); } else { S.user.recovery_codes_left = r.recovery_codes.length; showRecoveryCodes(r.recovery_codes); }
    } catch (ex) { err.textContent = ex.message; err.classList.remove("hidden"); }
  })));
}

/* ------------------------------------------------------------------------------------- users */
function twoStepChip(u) {
  if (!u.totp_enabled) return "";
  return stateChip(u.recovery_codes_left === 0 ? "warn" : "ok", u.recovery_codes_left === 0 ? L("دومرحله‌ای، بدون کد بازیابی", "Two-step, no recovery codes") : L("ورود دومرحله‌ای", "Two-step sign-in"));
}
async function resetTwoStep(u, url) {
  if (!(await confirmSheet({ title: L(`ورود دومرحله‌ای «${u.username}» برداشته شود؟`, `Reset two-step sign-in of “${u.username}”?`), text: L("برای کسی است که گوشی و کدهای بازیابی‌اش را گم کرده. از همه جا خارج می‌شود، دفعه بعد فقط با رمز وارد می‌شود و باید دوباره روشنش کند. پیش از این کار مطمئن شوید خودِ اوست که خواسته.", "For somebody who lost the phone and the recovery codes. They are signed out everywhere, sign in with the password only next time, and have to turn it on again. First make sure it is really them asking."), confirm: L("برداشتن", "Reset"), danger: true }))) return;
  try { await api(url, { method: "POST" }); toast(L("برداشته شد؛ کاربر باید دوباره آن را روشن کند.", "Done; the user has to turn it on again."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
}
function userEditSheet(u) {
  const s = sheet({
    title: L(`مشخصات ${u.username}`, `Details of ${u.username}`),
    body: `${field(L("نام نمایشی", "Display name"), `<input class="input" id="ue-name" maxlength="255" value="${esc(u.display_name || "")}" />`, L("نامی که روی صفحه و در گزارش‌ها دیده می‌شود.", "The name shown on screens and in reports."))}
      ${field(L("ایمیل", "Email"), `<input class="input ltr" type="email" id="ue-mail" maxlength="255" value="${esc(u.email || "")}" />`)}
      <p class="small muted">${L("نام کاربری عوض نمی‌شود، چون سابقه انتقال‌ها به آن وصل است.", "The user name cannot change: the transfer records belong to it.")}</p><div class="missing-line hidden" id="ue-err" role="alert"></div>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="ue-save">${L("ذخیره", "Save")}</button>`,
  });
  $("#ue-save", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    try {
      await api(`/api/auth/users/${u.id}`, { method: "PUT", json: { display_name: val("ue-name").trim(), email: val("ue-mail").trim() } });
      if (u.username === S.user.username && S.user.provider === "local") { S.user.display_name = val("ue-name").trim(); renderTop(); }
      s.close(); toast(L("ذخیره شد.", "Saved."), "ok"); drawPage();
    } catch (ex) { const err = $("#ue-err", s.el); err.textContent = ex.message; err.classList.remove("hidden"); }
  }));
}
const USER_TABS = () => [["users", L("حساب‌های این دستگاه", "Accounts of this device")], ["external", L("کاربران LDAP و SSO", "LDAP and SSO users")], ["sessions", L("نشست‌های باز", "Signed-in sessions")]];
PAGES.users = async (box) => {
  const t = tabs("users", USER_TABS());
  if (t.cur === "sessions") return drawSessions(box, t.html);
  const outside = t.cur === "external";
  const [users, roles] = await Promise.all([api(outside ? "/api/auth/external-accounts" : "/api/auth/users"), api("/api/admin/roles")]);
  const roleLabel = (n) => (roles.find((r) => r.name === n) || {}).display_name || n;
  const me = (u) => u.username === S.user.username && (outside ? u.provider : "local") === S.user.provider;
  const f = S.cache.usersF || (S.cache.usersF = { q: "" });
  box.innerHTML = `${pageHead(L("کاربران", "Users"), outside ? L("کسانی که با حساب LDAP یا SSO وارد شده‌اند. نام، رمز و گروهشان در همان سامانه تنظیم می‌شود؛ اینجا فقط ورود دومرحله‌ای‌شان را می‌شود برداشت.", "People who signed in with LDAP or SSO. Their name, password and groups are managed there; here you can only reset their two-step sign-in.") : L("حساب‌هایی که روی خود این دستگاه ساخته شده‌اند.", "Accounts made on this device itself."),
    outside ? "" : `<button type="button" class="btn btn-primary" id="add-user">${ic("plus")}<span>${L("کاربر تازه", "New user")}</span></button>`)}
    ${t.html}
    <div class="toolbar"><input class="input search" type="search" id="us-q" aria-label="${L("جستجو", "Search")}" placeholder="${L("نام، نام کاربری، ایمیل یا نقش…", "Name, user name, email or role…")}" value="${esc(f.q)}" /><span class="count" id="us-count" role="status"></span></div>
    <div id="us-list"></div>`;
  const draw = () => {
    const words = fold(f.q).split(/\s+/).filter(Boolean);
    const shown = users.filter((u) => { const hay = fold([u.username, u.display_name, u.email, roleLabel(u.role), u.provider].join(" ")); return words.every((w) => hay.includes(w)); });
    $("#us-count", box).textContent = L(`${num(shown.length)} کاربر`, `${num(shown.length)} users`);
    $("#us-list", box).innerHTML = shown.length ? `<div class="group">${shown.map((u) => `<div class="item">
      <span class="avatar" aria-hidden="true">${initials(u.display_name || u.username)}</span>
      <div class="grow" style="min-width:0">
        <div class="row wrap"><span class="item-title">${esc(u.display_name || u.username)}</span><span class="mono faint small">${esc(u.username)}</span>
          ${u.is_active === false ? stateChip("warn", L("غیرفعال", "Inactive")) : ""}${me(u) ? stateChip("tint", L("شما", "You")) : ""}${twoStepChip(u)}</div>
        <div class="item-sub">${[outside ? esc(u.provider === "oidc" ? "SSO" : "LDAP") : "", esc(roleLabel(u.role)), u.email ? `<bdi>${esc(u.email)}</bdi>` : "", u.last_login_at ? L("آخرین ورود ", "last sign-in ") + esc(when(u.last_login_at)) : L("هنوز وارد نشده", "never signed in")].filter(Boolean).join(" · ")}</div>
      </div>
      <span class="item-end">${outside && !u.totp_enabled ? "" : manageBtn(`data-user="${u.id}"`)}</span></div>`).join("")}</div>`
      : `<div class="card">${users.length ? emptyState("search", L("کاربری با این نام نیست", "No such user")) : emptyState("users", L("هنوز کسی با این روش وارد نشده", "Nobody has signed in this way yet"))}</div>`;
    $$("[data-user]", box).forEach((b) => b.addEventListener("click", () => {
      const u = users.find((x) => x.id === Number(b.dataset.user));
      if (outside) { menu(b, [{ label: L("برداشتن ورود دومرحله‌ای…", "Reset two-step sign-in…"), icon: "fingerprint", danger: true, run: () => (me(u) ? twoStepSheet() : resetTwoStep(u, `/api/auth/external-accounts/${u.id}/reset-2fa`)) }]); return; }
      menu(b, [
        { label: L("نام و ایمیل…", "Name and email…"), icon: "users", run: () => userEditSheet(u) },
        me(u) ? null : { label: L("تغییر نقش", "Change role"), icon: "key", run: () => userRoleSheet(u, roles) },
        { label: L("رمز تازه", "Set a new password"), icon: "lock", run: () => (me(u) ? openPasswordChange(false) : userPasswordSheet(u)) },
        u.totp_enabled ? { label: L("برداشتن ورود دومرحله‌ای…", "Reset two-step sign-in…"), icon: "fingerprint", run: () => (me(u) ? twoStepSheet() : resetTwoStep(u, `/api/auth/users/${u.id}/reset-2fa`)) } : null,
        appRole() === "kiosk" ? { label: L("حافظه امن سازمانی…", "Secure org storage…"), icon: "shield", run: async () => {
          try { const ov = await withPending(L("در حال بارگذاری…", "Loading…"), () => api("/api/admin/secure-storage")); assignSecureSheet(ov, u.username); } catch (err) { toast(err.message, "err"); }
        } } : null,
        me(u) ? null : { label: u.is_active ? L("غیرفعال کردن", "Deactivate") : L("فعال کردن", "Activate"), icon: "power", run: async () => {
          try { await withPending(L("در حال ذخیره…", "Saving…"), () => api(`/api/auth/users/${u.id}`, { method: "PUT", json: { is_active: !u.is_active } })); toast(u.is_active ? L("حساب غیرفعال شد و کاربر از همه جا خارج شد.", "Account deactivated and signed out.") : L("حساب فعال شد.", "Account activated."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
        } },
        me(u) ? null : { label: L("خارج کردن کاربر از همه جا", "Sign out everywhere"), icon: "logout", run: async () => {
          try { const r = await api(`/api/admin/sessions/revoke-user/${encodeURIComponent(u.username)}`, { method: "POST" }); toast(L(`کاربر از ${num(r.revoked)} جا خارج شد.`, `${r.revoked} session(s) closed.`), "ok"); } catch (err) { toast(err.message, "err"); }
        } },
        me(u) ? null : "-",
        me(u) ? null : { label: L("حذف", "Delete"), icon: "trash", danger: true, run: async () => {
          if (!(await confirmSheet({ title: L(`حساب «${u.username}» حذف شود؟`, `Delete the account “${u.username}”?`), text: L("سوابق انتقال‌های این کاربر پاک نمی‌شود.", "This user's transfer records are kept."), confirm: L("حذف حساب", "Delete account"), danger: true }))) return;
          try { await api(`/api/auth/users/${u.id}`, { method: "DELETE" }); toast(L("حساب حذف شد.", "Account deleted."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
        } },
      ]);
    }));
  };
  draw();
  bindTabs(box, "users");
  $("#us-q", box).addEventListener("input", (e) => { f.q = e.target.value; draw(); });
  $("#add-user", box)?.addEventListener("click", () => userSheet(roles));
};
