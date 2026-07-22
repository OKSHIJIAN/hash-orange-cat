/**
 * AiPay 集成 — 哈希橘猫会员系统
 * 纯前端方案（无后端）
 */

(function () {
  'use strict';

  // ==========================================
  // 配置
  // ==========================================
  const AIPAY_API_BASE = 'https://ipfqosxfiblaafciytzn.supabase.co/functions/v1/make-server-41dc007f';
  const AIPAY_API_KEY = 'aip_441t64166l5z6s274j563k433l3y';
  const AIPAY_PROJECT_ID = '1c5m0t3r23';
  const AIPAY_PRODUCT = 'cat';
  const AIPAY_CHECKOUT = 'https://aipay.vibstore.org/buy';
  const AIPAY_AUTH_URL = 'https://aipay.vibstore.org/auth/embedded?project=' + AIPAY_PROJECT_ID;
  const SUPABASE_ANON_KEY = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImlwZnFvc3hmaWJsYWFmY2l5dHpuIiwicm9sZSI6ImFub24iLCJpYXQiOjE3ODA5ODU5NTksImV4cCI6MjA5NjU2MTk1OX0.gArNwhFxvtyZAJ3QOtDQQBwmlxbSqUpmd33_ja85qgA';
  const SUPABASE_REST_URL = 'https://ipfqosxfiblaafciytzn.supabase.co/rest/v1/kv_store_41dc007f';

  const LS_USER_KEY = 'aipay_user';
  const LS_MEMBER_KEY = 'aipay_membership';
  const LS_FREE_USED_KEY = 'aipay_free_used';

  // DOM
  const vipArea = document.getElementById('vipArea');
  const btnVip = document.getElementById('btnVip');
  const btnLogin = document.getElementById('btnLogin');
  const vipInfo = document.getElementById('vipInfo');
  const vipBadge = document.getElementById('vipBadge');
  const vipUser = document.getElementById('vipUser');
  const loginOverlay = document.getElementById('aipayLoginOverlay');
  const loginIframe = document.getElementById('aipayLoginIframe');
  const loginClose = document.getElementById('aipayLoginClose');

  // ==========================================
  // 用户状态管理
  // ==========================================
  let currentUser = null;
  let membership = null;

  function loadUser() {
    try {
      const saved = localStorage.getItem(LS_USER_KEY);
      if (saved) {
        currentUser = JSON.parse(saved);
        // 同时恢复会员状态
        const memberSaved = localStorage.getItem(LS_MEMBER_KEY);
        if (memberSaved) {
          try { membership = JSON.parse(memberSaved); } catch (e) { /* ignore */ }
        }
        return currentUser;
      }
    } catch (e) { /* ignore */ }
    return null;
  }

  function saveUser(user) {
    currentUser = user;
    localStorage.setItem(LS_USER_KEY, JSON.stringify(user));
  }

  function clearUser() {
    currentUser = null;
    membership = null;
    localStorage.removeItem(LS_USER_KEY);
    localStorage.removeItem(LS_MEMBER_KEY);
  }

  // ==========================================
  // 会员状态查询
  // ==========================================
  async function checkMembership(userId) {
    if (!userId) return null;
    try {
      // 直接用 Supabase REST API 查 entitlement，绕过 Edge Function 的 API Key 鉴权问题
      const entKey = 'entitlement:a9592a8a-b846-4723-a193-00799929b4e7:' + AIPAY_PROJECT_ID + ':' + userId;
      const res = await fetch(
        SUPABASE_REST_URL + '?key=eq.' + encodeURIComponent(entKey) + '&select=value&limit=1',
        {
          headers: {
            'apikey': SUPABASE_ANON_KEY,
            'Authorization': 'Bearer ' + SUPABASE_ANON_KEY,
          }
        }
      );
      if (!res.ok) {
        console.warn('[AiPay] REST query http', res.status);
        return null;
      }
      const rows = await res.json();
      console.log('[AiPay] entitlement rows:', rows);
      if (!rows || rows.length === 0) return null;
      
      const data = rows[0].value;
      console.log('[AiPay] raw entitlement data:', JSON.stringify(data));

      // 计算 days_left
      let days_left = null;
      if (data.expiresAt) {
        days_left = Math.max(0, Math.ceil((data.expiresAt - Date.now()) / 86400000));
      }
      // planType === 'lifetime' → 永久
      const isLifetime = data.planType === 'lifetime';

      const normalized = {
        active: isLifetime || (days_left !== null && days_left > 0),
        plan_name: data.planName || '',
        days_left: isLifetime ? null : days_left,
        lifetime: isLifetime,
      };
      console.log('[AiPay] normalized membership:', normalized);
      return normalized;
    } catch (e) {
      console.error('[AiPay] check error:', e);
      return null;
    }
  }

  // ==========================================
  // UI 渲染
  // ==========================================
  function render() {
    if (!currentUser) {
      // 未登录
      btnLogin.style.display = '';
      btnVip.style.display = 'none';
      vipInfo.style.display = 'none';
      return;
    }

    // 已登录
    btnLogin.style.display = 'none';
    vipUser.style.display = '';
    vipUser.textContent = currentUser.name || currentUser.email || currentUser.user_id;

    if (membership && membership.active) {
      // 已开通 VIP
      btnVip.style.display = 'none';
      vipInfo.style.display = '';
      let badgeText = '✓ ' + (membership.plan_name || 'VIP');
      if (membership.lifetime) {
        badgeText += ' 永久';
      } else if (membership.days_left !== null && membership.days_left > 0) {
        badgeText += ' 剩余 ' + membership.days_left + ' 天';
      }
      vipBadge.textContent = badgeText;
    } else {
      // 未开通 VIP — 显示用户名 + 开通按钮
      vipUser.style.display = '';
      btnVip.style.display = '';
      vipInfo.style.display = 'none';
    }
  }

  // ==========================================
  // 登录流程（iframe + postMessage）
  // ==========================================
  function openLogin() {
    loginIframe.src = AIPAY_AUTH_URL;
    loginOverlay.style.display = 'flex';
  }

  function closeLogin() {
    loginOverlay.style.display = 'none';
    loginIframe.src = '';
  }

  // 监听 AiPay iframe 的 postMessage
  window.addEventListener('message', (e) => {
    if (e.data && e.data.type === 'aipay:auth') {
      const payload = e.data.payload;
      if (payload && payload.user_id) {
        saveUser({
          user_id: payload.user_id,
          email: payload.email || '',
          name: payload.name || payload.email || payload.user_id,
          session_token: payload.session_token || '',
        });
        closeLogin();
        // refreshMembership 内部已有 render()，不需要重复调用
        refreshMembership();
        if (typeof showToast === 'function') {
          showToast('🎉 登录成功！欢迎 ' + (payload.name || payload.email), 'success');
        }
      }
    }
  });

  // ==========================================
  // 会员状态刷新
  // ==========================================
  async function refreshMembership() {
    if (!currentUser || !currentUser.user_id) return;
    membership = await checkMembership(currentUser.user_id);
    // 缓存会员状态到 localStorage
    try { localStorage.setItem(LS_MEMBER_KEY, JSON.stringify(membership)); } catch (e) { /* ignore */ }
    render();
    return membership;
  }

  // ==========================================
  // 跳转收银台
  // ==========================================
  function openCheckout() {
    if (!currentUser || !currentUser.user_id) {
      openLogin();
      return;
    }
    const url = AIPAY_CHECKOUT + '/' + AIPAY_PRODUCT +
      '?user_id=' + encodeURIComponent(currentUser.user_id) +
      '&user_label=' + encodeURIComponent(currentUser.name || currentUser.email || currentUser.user_id);
    window.open(url, '_blank');

    // 打开收银台后，启动轮询（每 5 秒查一次，最多 3 分钟）
    startPolling();
  }

  // ==========================================
  // 支付后轮询检查
  // ==========================================
  let pollTimer = null;
  function startPolling() {
    stopPolling();
    let elapsed = 0;
    const maxTime = 180; // 3 分钟
    pollTimer = setInterval(async () => {
      elapsed += 5;
      if (elapsed > maxTime) {
        stopPolling();
        return;
      }
      await refreshMembership();
      if (membership && membership.active) {
        stopPolling();
        if (typeof showToast === 'function') {
          showToast('🎉 会员开通成功！', 'success');
        }
        if (typeof Logger !== 'undefined') {
          Logger.success('🎉 会员开通成功: ' + (membership.plan_name || 'VIP'));
        }
      }
    }, 5000);
  }

  function stopPolling() {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  // ==========================================
  // 事件绑定
  // ==========================================
  btnLogin.addEventListener('click', openLogin);
  btnVip.addEventListener('click', openCheckout);
  loginClose.addEventListener('click', closeLogin);
  loginOverlay.addEventListener('click', (e) => {
    if (e.target === loginOverlay) closeLogin();
  });

  // ==========================================
  // 初始化
  // ==========================================
  loadUser();
  if (currentUser) {
    refreshMembership();
  }
  render();

  // 每 60 秒自动刷新会员状态
  setInterval(refreshMembership, 60000);

  // ==========================================
  // 公开 API：给 app.js 调用
  // ==========================================
  window.AiPay = {
    /** 是否已登录 */
    isLoggedIn() { return !!currentUser; },
    /** 是否已开通会员 */
    isMember() { return !!(membership && membership.active); },
    /** 获取当前用户 */
    getUser() { return currentUser; },
    /** 获取会员信息 */
    getMembership() { return membership; },
    /** 弹出登录框 */
    openLogin() { openLogin(); },
    /** 跳转收银台 */
    openCheckout() { openCheckout(); },
    /** 刷新会员状态 */
    refreshMembership() { return refreshMembership(); },
    /** 检查是否可以开始任务（未登录弹登录框，未开通会员检查任务数） */
    async canStartTask() {
      // 未登录 → 弹登录框
      if (!currentUser) {
        openLogin();
        return false;
      }
      // 已开通会员 → 无限制
      await refreshMembership();
      if (membership && membership.active) {
        return true;
      }
      // 未开通会员 → 只允许 1 次免费
      const freeUsed = parseInt(localStorage.getItem(LS_FREE_USED_KEY)) || 0;
      if (freeUsed >= 1) {
        // 用掉免费额度 → 打开购买页面
        openCheckout();
        return false;
      }
      return true; // 首次免费
    },

    /** 标记免费额度已用 */
    markFreeUsed() {
      localStorage.setItem(LS_FREE_USED_KEY, '1');
    },
  };

})();
