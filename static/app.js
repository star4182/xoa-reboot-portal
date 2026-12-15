(() => {
  const cfg = window.PORTAL_CONFIG || {
    allowedActions: ["hard_reboot", "clean_reboot", "start"],
    actionLabels: {},
    ldapEnabled: true,
  };

  const REASON_PRESETS = {
    hard_reboot: ["OOM 内存溢出死机", "系统夯死 / SSH 无响应", "Kernel Panic 异常卡死"],
    clean_reboot: ["配置变更优雅重启", "例行维护重启", "服务异常重启"],
    start: ["业务恢复开机", "宿主机维护后拉起", "OOM 异常关机后拉起"],
  };

  const state = {
    user: null,
    vms: [],
    filterState: "ALL",
    searchText: "",
    activeTarget: null,
    pollTimer: null,
  };

  const el = {
    loginGate: document.getElementById("loginGate"),
    loginForm: document.getElementById("loginForm"),
    loginUsername: document.getElementById("loginUsername"),
    loginPassword: document.getElementById("loginPassword"),
    loginError: document.getElementById("loginError"),
    loginSubmitBtn: document.getElementById("loginSubmitBtn"),
    consoleShell: document.getElementById("consoleShell"),

    healthBadge: document.getElementById("healthBadge"),
    healthText: document.getElementById("healthText"),
    userChip: document.getElementById("userChip"),
    userAvatar: document.getElementById("userAvatar"),
    userDisplay: document.getElementById("userDisplay"),
    auditBtn: document.getElementById("auditBtn"),
    auditCountBadge: document.getElementById("auditCountBadge"),
    refreshBtn: document.getElementById("refreshBtn"),
    logoutBtn: document.getElementById("logoutBtn"),
    alertBanner: document.getElementById("alertBanner"),
    stateFilterGroup: document.getElementById("stateFilterGroup"),
    countAll: document.getElementById("countAll"),
    countRunning: document.getElementById("countRunning"),
    countHalted: document.getElementById("countHalted"),
    countOther: document.getElementById("countOther"),
    searchInput: document.getElementById("searchInput"),
    clearSearchBtn: document.getElementById("clearSearchBtn"),
    tableSummary: document.getElementById("tableSummary"),
    vmTableBody: document.getElementById("vmTableBody"),

    actionModal: document.getElementById("actionModal"),
    modalTitle: document.getElementById("modalTitle"),
    modalSubtitle: document.getElementById("modalSubtitle"),
    modalCloseBtn: document.getElementById("modalCloseBtn"),
    modalBodyForm: document.getElementById("modalBodyForm"),
    modalBodyProgress: document.getElementById("modalBodyProgress"),
    dangerNotice: document.getElementById("dangerNotice"),
    confirmVmName: document.getElementById("confirmVmName"),
    confirmVmIps: document.getElementById("confirmVmIps"),
    confirmVmHost: document.getElementById("confirmVmHost"),
    confirmVmMeta: document.getElementById("confirmVmMeta"),
    modalOperator: document.getElementById("modalOperator"),
    reasonChips: document.getElementById("reasonChips"),
    modalReason: document.getElementById("modalReason"),
    confirmExpectedHint: document.getElementById("confirmExpectedHint"),
    modalConfirmInput: document.getElementById("modalConfirmInput"),
    modalError: document.getElementById("modalError"),
    modalCancelBtn: document.getElementById("modalCancelBtn"),
    modalSubmitBtn: document.getElementById("modalSubmitBtn"),
    modalDoneBtn: document.getElementById("modalDoneBtn"),

    progressSpinner: document.getElementById("progressSpinner"),
    progressHeadline: document.getElementById("progressHeadline"),
    progressSubline: document.getElementById("progressSubline"),
    progressMeta: document.getElementById("progressMeta"),
    postPingBtn: document.getElementById("postPingBtn"),
    postPingResult: document.getElementById("postPingResult"),

    auditDrawer: document.getElementById("auditDrawer"),
    auditList: document.getElementById("auditList"),
    refreshAuditBtn: document.getElementById("refreshAuditBtn"),
    closeAuditBtn: document.getElementById("closeAuditBtn"),
  };

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatUserDisplay(user) {
    if (!user) return "未登录";
    if (user.name && user.name !== user.username) {
      return `${user.name} (${user.username})`;
    }
    return user.username || user.name || "已登录";
  }

  function showLoginGate(message = "") {
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
    closeActionModal();
    el.auditDrawer.classList.add("hidden");
    el.consoleShell.classList.add("hidden");
    el.loginGate.classList.remove("hidden");
    if (message) {
      el.loginError.textContent = message;
      el.loginError.classList.remove("hidden");
    } else {
      el.loginError.classList.add("hidden");
      el.loginError.textContent = "";
    }
    el.loginUsername.focus();
  }

  function enterConsole(user) {
    state.user = user;
    el.loginGate.classList.add("hidden");
    el.consoleShell.classList.remove("hidden");

    const label = formatUserDisplay(user);
    el.userDisplay.textContent = label;
    el.userAvatar.textContent = (label[0] || "U").toUpperCase();
    el.userChip.title = user && user.email ? `${label} · ${user.email}` : label;
    el.logoutBtn.classList.toggle("hidden", !cfg.ldapEnabled);

    checkHealth();
    loadVms();
    loadAuditLogs();
  }

  function handleUnauthorized(resp, data) {
    if (resp && resp.status === 401) {
      showLoginGate((data && data.error) || "会话已过期，请重新登录 LDAP");
      return true;
    }
    return false;
  }

  function showAlert(msg) {
    if (!msg) {
      el.alertBanner.classList.add("hidden");
      el.alertBanner.textContent = "";
      return;
    }
    el.alertBanner.textContent = msg;
    el.alertBanner.classList.remove("hidden");
  }

  async function initAuth() {
    try {
      const resp = await fetch("/api/auth/me");
      const data = await resp.json();
      if (data.authenticated) {
        enterConsole(data.user || { username: "ops", name: "运维人员" });
      } else {
        showLoginGate();
      }
    } catch (err) {
      showLoginGate("无法连接后端认证服务，请确认服务已启动");
    }
  }

  async function checkHealth() {
    el.healthBadge.className = "health-badge checking";
    el.healthText.textContent = "检测 XOA 连接...";
    try {
      const resp = await fetch("/api/health");
      const data = await resp.json();
      if (handleUnauthorized(resp, data)) return;
      if (data.ok) {
        el.healthBadge.className = "health-badge ok";
        const days = data.token_remaining_days != null ? ` · Token 剩余 ${data.token_remaining_days} 天` : "";
        const renewTag = data.auto_renew_enabled ? " (自动续期)" : "";
        el.healthText.textContent = `XOA 已连接 (${data.xoa_url})${days}${renewTag}`;
        el.healthBadge.title = data.token_expires_at
          ? `当前 Token 有效期至 ${data.token_expires_at}`
          : "XOA API 连接正常";
      } else {
        el.healthBadge.className = "health-badge err";
        el.healthText.textContent = data.message || "XOA 连接异常";
      }
    } catch (err) {
      el.healthBadge.className = "health-badge err";
      el.healthText.textContent = "后端服务不可达";
    }
  }

  async function loadVms() {
    el.refreshBtn.disabled = true;
    el.refreshBtn.textContent = "刷新中...";
    showAlert("");
    try {
      const resp = await fetch("/api/vms");
      const data = await resp.json();
      if (handleUnauthorized(resp, data)) return;
      if (!resp.ok || !data.ok) {
        showAlert(data.error || `拉取虚拟机失败 (HTTP ${resp.status})`);
        state.vms = [];
      } else {
        state.vms = data.vms || [];
      }
    } catch (err) {
      showAlert(`网络错误：无法获取虚拟机列表 (${err.message})`);
      state.vms = [];
    } finally {
      el.refreshBtn.disabled = false;
      el.refreshBtn.textContent = "刷新列表";
      updateCounts();
      renderTable();
    }
  }

  function updateCounts() {
    const total = state.vms.length;
    const running = state.vms.filter((v) => v.power_state === "Running").length;
    const halted = state.vms.filter((v) => v.power_state === "Halted").length;
    const other = total - running - halted;

    el.countAll.textContent = total;
    el.countRunning.textContent = running;
    el.countHalted.textContent = halted;
    el.countOther.textContent = other;
  }

  function filterVms() {
    const query = state.searchText.trim().toLowerCase();
    const multiTokens = query
      ? query.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean)
      : [];

    return state.vms.filter((vm) => {
      if (state.filterState === "Running" && vm.power_state !== "Running") return false;
      if (state.filterState === "Halted" && vm.power_state !== "Halted") return false;
      if (state.filterState === "Other" && (vm.power_state === "Running" || vm.power_state === "Halted")) {
        return false;
      }

      if (!query) return true;

      const haystack = [
        vm.name_label,
        vm.name_description,
        vm.id,
        vm.uuid,
        vm.host_ip,
        vm.host_name,
        ...(vm.ips || []),
        ...(vm.tags || []),
      ]
        .join(" ")
        .toLowerCase();

      if (multiTokens.length > 1) {
        return multiTokens.some((tok) => haystack.includes(tok));
      }
      return haystack.includes(query);
    });
  }

  function stateBadgeHtml(powerState) {
    const cls =
      powerState === "Running"
        ? "state-running"
        : powerState === "Halted"
        ? "state-halted"
        : "state-other";
    return `<span class="state-badge ${cls}">${escapeHtml(powerState)}</span>`;
  }

  function renderIpList(vm) {
    if (!vm.ips || vm.ips.length === 0) {
      return `<span class="vm-desc">未检测到 IPv4（未装 Guest Tools 或未开机）</span>`;
    }
    return `<div class="ip-stack">${vm.ips
      .map(
        (ip) => `
      <div class="ip-row">
        <span class="ip-chip" data-copy="${escapeHtml(ip)}" title="点击复制 IP">${escapeHtml(ip)}</span>
        <button class="ping-btn" type="button" data-ping-ip="${escapeHtml(ip)}">Ping</button>
        <span class="ping-res" data-ping-res="${escapeHtml(ip)}"></span>
      </div>`
      )
      .join("")}</div>`;
  }

  function renderActions(vm) {
    const allowed = cfg.allowedActions || ["hard_reboot", "start"];
    const buttons = [];

    if (allowed.includes("start") && vm.power_state !== "Running") {
      buttons.push(
        `<button class="btn btn-success btn-sm" type="button" data-action="start" data-vm-id="${escapeHtml(
          vm.id
        )}">开机</button>`
      );
    }

    if (allowed.includes("hard_reboot") && vm.power_state !== "Halted") {
      buttons.push(
        `<button class="btn btn-danger btn-sm" type="button" data-action="hard_reboot" data-vm-id="${escapeHtml(
          vm.id
        )}">强制重启</button>`
      );
    }

    if (allowed.includes("clean_reboot") && vm.power_state === "Running") {
      buttons.push(
        `<button class="btn btn-warning-outline btn-sm" type="button" data-action="clean_reboot" data-vm-id="${escapeHtml(
          vm.id
        )}">优雅重启</button>`
      );
    }

    return `<div class="row-actions">${buttons.join("")}</div>`;
  }

  function renderHostCell(vm) {
    if (!vm.host_ip && !vm.host_name) {
      return `<span class="vm-desc">-</span>`;
    }
    const ipHtml = vm.host_ip
      ? `<span class="ip-chip" data-copy="${escapeHtml(vm.host_ip)}" title="点击复制物理机 IP">${escapeHtml(
          vm.host_ip
        )}</span>`
      : "";
    const nameHtml =
      vm.host_name && vm.host_name !== vm.host_ip
        ? `<div class="vm-desc mono">${escapeHtml(vm.host_name)}</div>`
        : "";
    return `${ipHtml}${nameHtml}`;
  }

  function renderTable() {
    const rows = filterVms();
    el.tableSummary.textContent = `当前显示 ${rows.length} / ${state.vms.length} 台虚拟机`;

    if (rows.length === 0) {
      el.vmTableBody.innerHTML = `<tr><td colspan="6" class="empty-cell">没有匹配的虚拟机，请调整搜索条件或刷新列表。</td></tr>`;
      return;
    }

    el.vmTableBody.innerHTML = rows
      .map((vm) => {
        const cpuStr = vm.cpus != null ? `${vm.cpus} vCPU` : "-";
        const memStr = vm.memory_gb != null ? `${vm.memory_gb} GiB` : "-";
        const tagsHtml =
          vm.tags && vm.tags.length
            ? `<div class="tag-list">${vm.tags.map((t) => `<span class="tag">${escapeHtml(t)}</span>`).join("")}</div>`
            : "";
        const descHtml = vm.name_description ? `<div class="vm-desc">${escapeHtml(vm.name_description)}</div>` : "";

        return `
        <tr>
          <td>
            <div class="vm-name">${escapeHtml(vm.name_label)}</div>
            ${descHtml}
            ${tagsHtml}
            <div class="vm-uuid">${escapeHtml(vm.id)}</div>
          </td>
          <td>${renderIpList(vm)}</td>
          <td>${renderHostCell(vm)}</td>
          <td><span class="mono">${escapeHtml(cpuStr)}</span><div class="vm-desc mono">${escapeHtml(memStr)}</div></td>
          <td>${stateBadgeHtml(vm.power_state)}</td>
          <td>${renderActions(vm)}</td>
        </tr>`;
      })
      .join("");
  }

  async function runPing(ip, resultEl, triggerBtn) {
    if (triggerBtn) triggerBtn.disabled = true;
    resultEl.className = "ping-res";
    resultEl.textContent = "探测中...";
    try {
      const resp = await fetch("/api/ping", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip }),
      });
      const data = await resp.json();
      if (handleUnauthorized(resp, data)) return;
      if (resp.ok && data.ok) {
        if (data.reachable) {
          resultEl.className = "ping-res ok";
          resultEl.textContent = `通 (${data.elapsed_ms}ms)`;
        } else {
          resultEl.className = "ping-res fail";
          resultEl.textContent = "不通";
        }
      } else {
        resultEl.className = "ping-res fail";
        resultEl.textContent = data.error || "探测失败";
      }
    } catch (err) {
      resultEl.className = "ping-res fail";
      resultEl.textContent = "探测异常";
    } finally {
      if (triggerBtn) triggerBtn.disabled = false;
    }
  }

  function renderReasonChips(action) {
    const presets = REASON_PRESETS[action] || REASON_PRESETS.hard_reboot;
    el.reasonChips.innerHTML = presets
      .map((txt) => `<button type="button" class="chip-btn" data-reason="${escapeHtml(txt)}">${escapeHtml(txt)}</button>`)
      .join("");
  }

  function openActionModal(vmId, action) {
    const vm = state.vms.find((v) => v.id === vmId);
    if (!vm) return;

    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }

    state.activeTarget = { vm, action };
    const actionLabel = (cfg.actionLabels && cfg.actionLabels[action]) || action;

    el.modalTitle.textContent = `确认执行：${actionLabel}`;
    el.modalSubtitle.textContent = `目标虚拟机：${vm.name_label}`;

    if (action === "hard_reboot") {
      el.dangerNotice.className = "danger-notice";
      el.dangerNotice.innerHTML =
        "<strong>高危操作提示：</strong>「强制重启 (Hard Reboot)」等效于物理服务器直接断电重启，未落盘数据可能丢失。仅限 OOM 死机、内核卡死或 SSH 彻底无响应时使用。";
      el.modalSubmitBtn.className = "btn btn-danger";
      el.modalSubmitBtn.textContent = "确认强制重启";
    } else if (action === "clean_reboot") {
      el.dangerNotice.className = "danger-notice soft";
      el.dangerNotice.innerHTML =
        "<strong>操作提示：</strong>「优雅重启 (Clean Reboot)」会通知客户机操作系统正常关机并重启，若 VM 已因 OOM 彻底卡死可能无效，请改用强制重启。";
      el.modalSubmitBtn.className = "btn btn-primary";
      el.modalSubmitBtn.textContent = "确认优雅重启";
    } else {
      el.dangerNotice.className = "danger-notice soft";
      el.dangerNotice.innerHTML =
        "<strong>开机提示：</strong>将通过 XOA 启动当前处于关机状态的虚拟机，并记录实名审计日志。";
      el.modalSubmitBtn.className = "btn btn-success";
      el.modalSubmitBtn.textContent = "确认开机";
    }

    el.confirmVmName.textContent = vm.name_label;
    el.confirmVmIps.textContent = vm.ips && vm.ips.length ? vm.ips.join(", ") : "无 IP 记录";
    el.confirmVmHost.textContent =
      vm.host_ip && vm.host_name && vm.host_name !== vm.host_ip
        ? `${vm.host_ip} (${vm.host_name})`
        : vm.host_ip || vm.host_name || "未知";
    el.confirmVmMeta.textContent = `${vm.power_state} / ${vm.id}`;

    el.modalOperator.value = formatUserDisplay(state.user);
    el.modalOperator.readOnly = Boolean(cfg.ldapEnabled);

    renderReasonChips(action);
    el.modalReason.value = action === "hard_reboot" ? "OOM 内存溢出死机" : action === "start" ? "业务恢复开机" : "";
    el.modalConfirmInput.value = "";
    el.confirmExpectedHint.textContent = vm.main_ip ? `${vm.main_ip} 或 ${vm.name_label}` : vm.name_label;

    el.modalError.classList.add("hidden");
    el.modalError.textContent = "";

    el.modalBodyForm.classList.remove("hidden");
    el.modalBodyProgress.classList.add("hidden");
    el.modalCancelBtn.classList.remove("hidden");
    el.modalSubmitBtn.classList.remove("hidden");
    el.modalSubmitBtn.disabled = false;
    el.modalDoneBtn.classList.add("hidden");

    el.actionModal.classList.remove("hidden");
    el.modalConfirmInput.focus();
  }

  function closeActionModal() {
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
    state.activeTarget = null;
    el.actionModal.classList.add("hidden");
  }

  function setModalError(msg) {
    if (!msg) {
      el.modalError.classList.add("hidden");
      el.modalError.textContent = "";
      return;
    }
    el.modalError.textContent = msg;
    el.modalError.classList.remove("hidden");
  }

  function submitBtnLabel(action) {
    if (action === "hard_reboot") return "确认强制重启";
    if (action === "start") return "确认开机";
    return "确认执行";
  }

  async function submitAction() {
    if (!state.activeTarget) return;
    const { vm, action } = state.activeTarget;

    const operator = el.modalOperator.value.trim();
    const reason = el.modalReason.value.trim();
    const confirmText = el.modalConfirmInput.value.trim();

    if (!operator) {
      setModalError("缺少操作人身份，请重新登录");
      return;
    }
    if (!reason) {
      setModalError("请填写操作原因");
      el.modalReason.focus();
      return;
    }
    const validTargets = new Set([vm.name_label, vm.id, vm.uuid, ...(vm.ips || [])].filter(Boolean));
    if (!validTargets.has(confirmText)) {
      setModalError("防误触校验未通过：请输入准确的虚拟机 IP 或名称");
      el.modalConfirmInput.focus();
      return;
    }

    setModalError("");
    el.modalSubmitBtn.disabled = true;
    el.modalSubmitBtn.textContent = "下发中...";

    try {
      const resp = await fetch(`/api/vms/${encodeURIComponent(vm.id)}/action`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action,
          operator,
          reason,
          confirm_text: confirmText,
        }),
      });
      const data = await resp.json();
      if (handleUnauthorized(resp, data)) return;
      if (!resp.ok || !data.ok) {
        setModalError(data.error || `执行失败 (HTTP ${resp.status})`);
        el.modalSubmitBtn.disabled = false;
        el.modalSubmitBtn.textContent = submitBtnLabel(action);
        return;
      }

      showProgressView(vm, action, data);
      loadAuditLogs();
    } catch (err) {
      setModalError(`网络异常：${err.message}`);
      el.modalSubmitBtn.disabled = false;
      el.modalSubmitBtn.textContent = submitBtnLabel(action);
    }
  }

  function showProgressView(vm, action, actionResp) {
    el.modalBodyForm.classList.add("hidden");
    el.modalBodyProgress.classList.remove("hidden");
    el.modalCancelBtn.classList.add("hidden");
    el.modalSubmitBtn.classList.add("hidden");
    el.modalDoneBtn.classList.remove("hidden");

    el.progressSpinner.className = "spinner";
    el.progressHeadline.textContent = actionResp.message || "指令已下发至 XOA";
    el.progressSubline.textContent = actionResp.task_id
      ? `异步任务已创建 (Task ID: ${actionResp.task_id})，正在跟踪执行状态...`
      : "已完成下发，正在刷新虚拟机最新状态...";

    const lines = [
      `目标 VM : ${vm.name_label} (${vm.id})`,
      `操作动作: ${action}`,
      `操作人  : ${formatUserDisplay(state.user)}`,
      `HTTP 状态: ${actionResp.http_status}`,
      `Task ID : ${actionResp.task_id || "无（同步返回）"}`,
    ];
    el.progressMeta.textContent = lines.join("\n");

    if (vm.main_ip) {
      el.postPingBtn.classList.remove("hidden");
      el.postPingResult.textContent = "";
      el.postPingResult.className = "ping-inline";
      el.postPingBtn.onclick = () => runPing(vm.main_ip, el.postPingResult, el.postPingBtn);
    } else {
      el.postPingBtn.classList.add("hidden");
    }

    if (!actionResp.task_id) {
      el.progressSpinner.className = "spinner done";
      refreshSingleVm(vm.id);
      return;
    }

    let attempts = 0;
    const maxAttempts = 25;
    state.pollTimer = setInterval(async () => {
      attempts += 1;
      try {
        const resp = await fetch(`/api/tasks/${encodeURIComponent(actionResp.task_id)}`);
        const data = await resp.json();
        if (handleUnauthorized(resp, data)) return;
        if (data.ok) {
          const st = data.status;
          el.progressMeta.textContent = `${lines.join("\n")}\n任务状态: ${st} (第 ${attempts} 次查询)`;
          if (st === "success" || st === "completed_or_expired") {
            clearInterval(state.pollTimer);
            state.pollTimer = null;
            el.progressSpinner.className = "spinner done";
            el.progressHeadline.textContent = "XOA 执行完成";
            el.progressSubline.textContent =
              action === "start"
                ? "虚拟机开机指令已由 XOA 完成调度，建议等待 15-30 秒后刷新或 Ping 验证。"
                : "虚拟机重启指令已由 XOA 完成调度，建议等待 15-30 秒后点击 Ping 验证业务恢复。";
            refreshSingleVm(vm.id);
            loadAuditLogs();
          } else if (st === "failure") {
            clearInterval(state.pollTimer);
            state.pollTimer = null;
            el.progressSpinner.className = "spinner err";
            el.progressHeadline.textContent = "XOA 任务执行失败";
            el.progressSubline.textContent = "请检查任务详情或联系基础设施管理员处理。";
            loadAuditLogs();
          }
        }
      } catch (err) {
        // ignore transient poll errors
      }

      if (attempts >= maxAttempts && state.pollTimer) {
        clearInterval(state.pollTimer);
        state.pollTimer = null;
        el.progressSpinner.className = "spinner done";
        el.progressSubline.textContent = "轮询超时，请刷新列表或查看 XOA 控制台确认最终状态。";
        refreshSingleVm(vm.id);
      }
    }, 1500);
  }

  async function refreshSingleVm(vmId) {
    try {
      const resp = await fetch(`/api/vms/${encodeURIComponent(vmId)}`);
      const data = await resp.json();
      if (handleUnauthorized(resp, data)) return;
      if (resp.ok && data.ok && data.vm) {
        const idx = state.vms.findIndex((v) => v.id === vmId);
        if (idx >= 0) {
          state.vms[idx] = data.vm;
        }
        updateCounts();
        renderTable();
      }
    } catch (err) {
      // ignore
    }
  }

  async function loadAuditLogs() {
    try {
      const resp = await fetch("/api/audit?limit=100");
      const data = await resp.json();
      if (handleUnauthorized(resp, data)) return;
      if (!resp.ok || !data.ok) return;
      const records = data.records || [];
      el.auditCountBadge.textContent = records.length;

      if (records.length === 0) {
        el.auditList.innerHTML = `<div class="empty-cell">暂无操作记录</div>`;
        return;
      }

      el.auditList.innerHTML = records
        .map((rec) => {
          const ips = Array.isArray(rec.vm_ips) && rec.vm_ips.length ? rec.vm_ips.join(", ") : "无 IP";
          const st = rec.task_status || "unknown";
          const actionLabel =
            rec.action === "ldap_login"
              ? "LDAP 登录"
              : (cfg.actionLabels && cfg.actionLabels[rec.action]) || rec.action;
          return `
          <div class="audit-item">
            <div class="audit-top">
              <span class="audit-vm">${escapeHtml(rec.vm_name)} <span class="mono" style="color:#94a3b8;font-weight:400;">(${escapeHtml(
                ips
              )})</span></span>
              <span class="audit-status ${escapeHtml(st)}">${escapeHtml(st)}</span>
            </div>
            <div class="audit-meta">
              <span>操作：<strong>${escapeHtml(actionLabel)}</strong> ｜ 操作人：${escapeHtml(rec.operator)} (${escapeHtml(
            rec.client_ip
          )})</span>
              ${rec.host_ip ? `<span>物理机：<span class="mono">${escapeHtml(rec.host_ip)}</span></span>` : ""}
              <span>原因：${escapeHtml(rec.reason)}</span>
              <span>时间：${escapeHtml(rec.timestamp)}${rec.task_id ? ` ｜ Task: ${escapeHtml(rec.task_id)}` : ""}</span>
              ${rec.detail ? `<span style="color:#fca5a5;">详情：${escapeHtml(rec.detail)}</span>` : ""}
            </div>
          </div>`;
        })
        .join("");
    } catch (err) {
      // ignore
    }
  }

  // 登录表单提交
  el.loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const username = el.loginUsername.value.trim();
    const password = el.loginPassword.value;
    if (!username || !password) {
      el.loginError.textContent = "请输入 LDAP 账号和密码";
      el.loginError.classList.remove("hidden");
      return;
    }

    el.loginError.classList.add("hidden");
    el.loginSubmitBtn.disabled = true;
    el.loginSubmitBtn.textContent = "正在验证 LDAP...";

    try {
      const resp = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password }),
      });
      const data = await resp.json();
      if (!resp.ok || !data.ok) {
        el.loginError.textContent = data.error || "LDAP 身份验证失败";
        el.loginError.classList.remove("hidden");
        return;
      }
      el.loginPassword.value = "";
      enterConsole(data.user);
    } catch (err) {
      el.loginError.textContent = `登录请求异常：${err.message}`;
      el.loginError.classList.remove("hidden");
    } finally {
      el.loginSubmitBtn.disabled = false;
      el.loginSubmitBtn.textContent = "验证并进入控制台";
    }
  });

  el.logoutBtn.addEventListener("click", async () => {
    try {
      await fetch("/api/auth/logout", { method: "POST" });
    } catch (err) {
      // ignore
    }
    state.user = null;
    state.vms = [];
    showLoginGate();
  });

  el.refreshBtn.addEventListener("click", () => {
    checkHealth();
    loadVms();
  });

  el.stateFilterGroup.addEventListener("click", (e) => {
    const btn = e.target.closest(".pill");
    if (!btn) return;
    document.querySelectorAll(".pill").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    state.filterState = btn.dataset.state || "ALL";
    renderTable();
  });

  el.searchInput.addEventListener("input", (e) => {
    state.searchText = e.target.value;
    el.clearSearchBtn.classList.toggle("hidden", !state.searchText);
    renderTable();
  });

  el.clearSearchBtn.addEventListener("click", () => {
    state.searchText = "";
    el.searchInput.value = "";
    el.clearSearchBtn.classList.add("hidden");
    renderTable();
    el.searchInput.focus();
  });

  el.vmTableBody.addEventListener("click", (e) => {
    const copyEl = e.target.closest("[data-copy]");
    if (copyEl) {
      const text = copyEl.dataset.copy;
      if (navigator.clipboard && text) {
        navigator.clipboard.writeText(text).then(() => {
          const orig = copyEl.textContent;
          copyEl.textContent = "已复制";
          setTimeout(() => {
            copyEl.textContent = orig;
          }, 900);
        });
      }
      return;
    }

    const pingBtn = e.target.closest("[data-ping-ip]");
    if (pingBtn) {
      const ip = pingBtn.dataset.pingIp;
      const row = pingBtn.closest(".ip-row");
      const resEl = row ? row.querySelector("[data-ping-res]") : null;
      if (ip && resEl) runPing(ip, resEl, pingBtn);
      return;
    }

    const actionBtn = e.target.closest("[data-action]");
    if (actionBtn) {
      const vmId = actionBtn.dataset.vmId;
      const action = actionBtn.dataset.action;
      if (vmId && action) openActionModal(vmId, action);
    }
  });

  // 快捷原因事件委托（随不同操作动态渲染）
  el.reasonChips.addEventListener("click", (e) => {
    const chip = e.target.closest(".chip-btn");
    if (!chip) return;
    el.modalReason.value = chip.dataset.reason || "";
  });

  el.modalSubmitBtn.addEventListener("click", submitAction);
  el.modalCancelBtn.addEventListener("click", closeActionModal);
  el.modalDoneBtn.addEventListener("click", closeActionModal);
  el.modalCloseBtn.addEventListener("click", closeActionModal);

  el.modalConfirmInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") submitAction();
  });

  el.auditBtn.addEventListener("click", () => {
    loadAuditLogs();
    el.auditDrawer.classList.remove("hidden");
  });
  el.closeAuditBtn.addEventListener("click", () => el.auditDrawer.classList.add("hidden"));
  el.refreshAuditBtn.addEventListener("click", loadAuditLogs);
  el.auditDrawer.addEventListener("click", (e) => {
    if (e.target === el.auditDrawer) el.auditDrawer.classList.add("hidden");
  });

  initAuth();
})();
