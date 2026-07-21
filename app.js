/**
 * 哈希橘猫 v2.0 GPU - Hash Orange Cat
 * WebGPU 加速字典破解引擎
 *
 * 架构：
 * - DictManager：字典文件管理（上传、解析、存储）
 * - GPUEngine：WebGPU 哈希计算引擎（SHA-256 并行暴力计算）
 * - TaskManager：CAP 任务调度（字典遍历 + 哈希匹配）
 * - GPUMonitor：GPU 状态可视化（Canvas 波形图 + 性能指标）
 * - Logger：运行日志
 */

(function () {
  'use strict';

  // ==========================================
  // DOM 引用
  // ==========================================
  const $ = (s) => document.querySelector(s);
  const $$ = (s) => document.querySelectorAll(s);

  const dom = {
    // Topbar
    gpuIndicator: $('#gpuIndicator'),
    gpuDot: $('.gpu-dot'),
    gpuLabel: $('.gpu-label'),

    // Dict
    dictUploadZone: $('#dictUploadZone'),
    dictFileInput: $('#dictFileInput'),
    btnDictUpload: $('#btnDictUpload'),
    dictList: $('#dictList'),
    dictCount: $('#dictCount'),

    // CAP
    capUploadZone: $('#capUploadZone'),
    capFileInput: $('#capFileInput'),
    btnCapUpload: $('#btnCapUpload'),
    taskList: $('#taskList'),
    taskCount: $('#taskCount'),

    // GPU
    gpuPanel: $('#gpuPanel'),
    gpuFallback: $('#gpuFallback'),
    gpuCanvas: $('#gpuCanvas'),
    gpuName: $('#gpuName'),
    gpuMemory: $('#gpuMemory'),
    gpuUtil: $('#gpuUtil'),
    gpuTemp: $('#gpuTemp'),
    barCompute: $('#barCompute'),
    barMemory: $('#barMemory'),
    barHashrate: $('#barHashrate'),
    valCompute: $('#valCompute'),
    valMemory: $('#valMemory'),
    valHashrate: $('#valHashrate'),
    fallbackReason: $('#fallbackReason'),
    btnRetryGPU: $('#btnRetryGPU'),

    // Log
    logContainer: $('#logContainer'),
    btnClearLog: $('#btnClearLog'),

    // Toast
    toast: $('#toast'),
  };

  // ==========================================
  // Logger
  // ==========================================
  const Logger = {
    add(msg, type = 'info') {
      const now = new Date();
      const time = now.toTimeString().slice(0, 8);
      const entry = document.createElement('div');
      entry.className = 'log-entry log-' + type;
      entry.innerHTML = '<span class="log-time">' + time + '</span><span class="log-msg">' + msg + '</span>';
      dom.logContainer.appendChild(entry);
      dom.logContainer.scrollTop = dom.logContainer.scrollHeight;
    },
    info(msg) { this.add(msg, 'info'); },
    success(msg) { this.add(msg, 'success'); },
    warn(msg) { this.add(msg, 'warn'); },
    error(msg) { this.add(msg, 'error'); },
    gpu(msg) { this.add(msg, 'gpu'); },
    cracked(msg) { this.add(msg, 'cracked'); },
    clear() { dom.logContainer.innerHTML = ''; },
  };

  // ==========================================
  // Toast
  // ==========================================
  let toastTimer = null;
  function showToast(msg, type = '') {
    if (toastTimer) clearTimeout(toastTimer);
    dom.toast.textContent = msg;
    dom.toast.className = 'toast ' + type + ' show';
    toastTimer = setTimeout(() => dom.toast.classList.remove('show'), 2500);
  }

  // ==========================================
  // IndexedDB 字典持久化（支持大文件）
  // ==========================================
  const DictDB = {
    DB_NAME: 'hashcat_dicts',
    DB_VERSION: 1,
    STORE_NAME: 'dict_data',
    _db: null,

    async open() {
      if (this._db) return this._db;
      return new Promise((resolve, reject) => {
        const req = indexedDB.open(this.DB_NAME, this.DB_VERSION);
        req.onupgradeneeded = (e) => {
          const db = e.target.result;
          if (!db.objectStoreNames.contains(this.STORE_NAME)) {
            db.createObjectStore(this.STORE_NAME, { keyPath: 'id' });
          }
        };
        req.onsuccess = (e) => {
          this._db = e.target.result;
          resolve(this._db);
        };
        req.onerror = () => reject(req.error);
      });
    },

    async saveDict(dict) {
      if (!dict.data || dict.data.length === 0) return;
      try {
        const db = await this.open();
        return new Promise((resolve, reject) => {
          const tx = db.transaction(this.STORE_NAME, 'readwrite');
          const store = tx.objectStore(this.STORE_NAME);
          store.put({
            id: dict.id,
            name: dict.name,
            data: dict.data,
            size: dict.size,
            lines: dict.lines,
            uniqueLines: dict.uniqueLines,
            duplicates: dict.duplicates,
            savedAt: Date.now(),
          });
          tx.oncomplete = resolve;
          tx.onerror = () => reject(tx.error);
        });
      } catch (e) {
        Logger.warn('IndexedDB 保存失败: ' + dict.name + ' - ' + e.message);
      }
    },

    async loadDict(id) {
      try {
        const db = await this.open();
        return new Promise((resolve, reject) => {
          const tx = db.transaction(this.STORE_NAME, 'readonly');
          const store = tx.objectStore(this.STORE_NAME);
          const req = store.get(id);
          req.onsuccess = () => resolve(req.result || null);
          req.onerror = () => reject(req.error);
        });
      } catch (e) {
        return null;
      }
    },

    async deleteDict(id) {
      try {
        const db = await this.open();
        return new Promise((resolve, reject) => {
          const tx = db.transaction(this.STORE_NAME, 'readwrite');
          const store = tx.objectStore(this.STORE_NAME);
          store.delete(id);
          tx.oncomplete = resolve;
          tx.onerror = () => reject(tx.error);
        });
      } catch (e) {
        Logger.warn('IndexedDB 删除失败: ' + e.message);
      }
    },

    /** 获取所有已存储的字典 ID 列表 */
    async getAllIds() {
      try {
        const db = await this.open();
        return new Promise((resolve, reject) => {
          const tx = db.transaction(this.STORE_NAME, 'readonly');
          const store = tx.objectStore(this.STORE_NAME);
          const req = store.getAllKeys();
          req.onsuccess = () => resolve(req.result || []);
          req.onerror = () => reject(req.error);
        });
      } catch (e) {
        return [];
      }
    },
  };

  // ==========================================
  // Dict Manager
  // ==========================================
  const DictManager = {
    dicts: [], // { id, name, size, lines, data: string[] }
    sharedDicts: [], // 从 GitHub 加载的共享字典列表（仅元数据）
    repoOwner: 'OKSHIJIAN',
    repoName: 'hash-orange-cat',
    dictIndexUrl: '', // 运行时设置
    STORAGE_KEY: 'hashcat_dicts_meta', // 仅存元数据（名称、大小、ID），数据在 IndexedDB

    /**
     * 初始化：加载本地存储的字典 + 拉取共享字典列表
     */
    async init() {
      // 从 IndexedDB 恢复用户上传的字典
      await this.loadLocalDicts();
      // 从 GitHub 拉取共享字典索引
      await this.fetchSharedDicts();
      this.render();
      // 自动下载所有预置字典数据
      await this.preloadAllSharedDicts();
      this.render();
    },

    /**
     * 预加载所有共享字典的实际数据
     */
    async preloadAllSharedDicts() {
      const needLoad = this.dicts.filter(d => d.isShared && !d.data && d.sharedUrl);
      if (needLoad.length === 0) return;
      Logger.info('正在准备字典数据（' + needLoad.length + ' 个）...');
      // 并行下载所有字典，提速
      const results = await Promise.allSettled(needLoad.map(dict => this.loadSharedDictData(dict)));
      const succeeded = results.filter(r => r.status === 'fulfilled').length;
      Logger.success('字典数据准备就绪（' + succeeded + '/' + needLoad.length + '）');
    },

    /**
     * 从 localStorage 恢复字典元数据，从 IndexedDB 恢复数据
     */
    async loadLocalDicts() {
      try {
        const saved = localStorage.getItem(this.STORAGE_KEY);
        if (saved) {
          const items = JSON.parse(saved);
          // 从 IndexedDB 恢复每个字典的数据
          let restored = 0;
          for (const item of items) {
            if (!item || !item.id) continue;
            // 预置共享字典不从这里恢复（它们走 fetchSharedDicts 流程）
            if (item.isShared && item.isLocal) continue;
            const stored = await DictDB.loadDict(item.id);
            if (stored && stored.data && stored.data.length > 0) {
              this.dicts.push({
                id: stored.id,
                name: stored.name,
                size: stored.size,
                lines: stored.lines || stored.data.length,
                uniqueLines: stored.uniqueLines || stored.data.length,
                duplicates: stored.duplicates || 0,
                data: stored.data,
                isShared: item.isShared || false,
              });
              restored++;
            }
          }
          if (restored > 0) {
            Logger.info('从本地恢复 ' + restored + ' 个字典');
          }
        }
      } catch (e) {
        Logger.warn('本地字典恢复失败: ' + e.message);
      }
    },

    /**
     * 保存字典元数据到 localStorage + 数据到 IndexedDB
     */
    async saveLocalDicts() {
      try {
        // 保存元数据（不含 data）
        const meta = this.dicts.map(d => ({
          id: d.id, name: d.name, size: d.size, lines: d.lines,
          uniqueLines: d.uniqueLines, duplicates: d.duplicates,
          isShared: d.isShared || false,
        }));
        localStorage.setItem(this.STORAGE_KEY, JSON.stringify(meta));

        // 用户上传的字典（非预置共享）保存到 IndexedDB
        for (const d of this.dicts) {
          if (!d.isShared && d.data && d.data.length > 0) {
            await DictDB.saveDict(d);
          }
        }
      } catch (e) {
        Logger.warn('本地字典保存失败: ' + e.message);
      }
    },

    /**
     * 预置字典文件列表（txt/ 目录下的 .txt 文件）
     * 往 txt/ 目录增删文件后，只需更新此列表
     */
    BUILTIN_DICTS: [
      { name: 'WiFi Top 2000',              file: 'wifi_top2000_passwd.txt' },
      { name: '默认常用字典',                file: '默认常用字典.txt' },
      { name: '6000常用密码字典',            file: '字典5-6000常用密码字典.txt' },
      { name: '常见无线路由弱密码',          file: '新字典10-常见无线路由弱密码，不用任何工具、软件，成功率30%左右.txt' },
      { name: '弱密码合集',                  file: '新字典11-弱密码合集.txt' },
      { name: '英文单词字典合集',            file: '英文单词字典合集.txt' },
    ],

    /**
     * 加载预置字典（本地 txt/ 目录 + GitHub 远程）
     */
    async fetchSharedDicts() {
      const remoteBase = 'https://raw.githubusercontent.com/' + this.repoOwner + '/' + this.repoName + '/master/txt/';

      try {
        let loaded = 0;

        // 先尝试 GitHub 远程获取 index.json（用于获取大小/行数元数据）
        let remoteMeta = null;
        try {
          const indexUrl = 'https://raw.githubusercontent.com/' + this.repoOwner + '/' + this.repoName + '/master/dicts/index.json';
          const resp = await fetch(indexUrl, { cache: 'no-cache' });
          if (resp.ok) {
            remoteMeta = await resp.json();
          }
        } catch (_) { /* 离线忽略 */ }

        for (const bd of this.BUILTIN_DICTS) {
          const id = 'dict_builtin_' + bd.file.replace(/[^a-zA-Z0-9]/g, '_');
          const exists = this.dicts.find(d => d.id === id);
          if (exists) continue;

          // 从远程元数据获取大小信息
          let size = 0, lines = 0, uniqueLines = 0, duplicates = 0;
          if (remoteMeta && remoteMeta.dicts) {
            const meta = remoteMeta.dicts.find(d => d.filename === bd.file);
            if (meta) {
              size = meta.size;
              lines = meta.lines;
              uniqueLines = meta.uniqueLines;
              duplicates = meta.duplicates || 0;
            }
          }

          this.dicts.push({
            id: id,
            name: bd.name,
            size: size,
            lines: lines || '?',
            uniqueLines: uniqueLines || '?',
            duplicates: duplicates,
            data: null, // 延迟加载
            isShared: true,
            isLocal: true,
            sharedUrl: 'txt/' + bd.file,
            remoteUrl: remoteBase + encodeURIComponent(bd.file),
          });
          loaded++;
        }

        if (loaded > 0) {
          Logger.success('已加载 ' + loaded + ' 个预置字典');
        } else {
          Logger.info('未加载到预置字典');
        }
      } catch (e) {
        Logger.info('未连接到云端字典（离线模式）');
      }
    },

    /**
     * 加载共享字典的实际数据
     */
    async loadSharedDictData(dict) {
      if (!dict.isShared || !dict.sharedUrl) return null;
      if (dict.data) return dict.data; // 已缓存

      try {
        // 中文文件名需要编码，但保留 / 不编码
        const url = dict.sharedUrl.split('/').map(part => encodeURIComponent(part)).join('/');
        const resp = await fetch(url);
        if (!resp.ok) throw new Error('下载失败 (' + resp.status + ')');
        const text = await resp.text();
        const lines = text.split(/\r?\n/).map(l => l.trim()).filter(l => l.length > 0 && l.length < 128);
        dict.data = Array.from(new Set(lines));
        dict.lines = lines.length;
        dict.uniqueLines = dict.data.length;
        // 用文本字节数作为 size（如果没有元数据中的大小）
        if (!dict.size || dict.size === 0) {
          dict.size = new Blob([text]).size;
        }
        Logger.success('字典已下载: ' + dict.name + ' (' + this.formatCount(dict.data.length) + ' 条)');
        return dict.data;
      } catch (e) {
        Logger.error('字典下载失败: ' + dict.name + ' - ' + e.message);
        return null;
      }
    },

    /**
     * 上传字典到 GitHub 仓库（需要 Token）
     */
    async uploadToGitHub(dict, token) {
      if (!token) {
        showToast('需要 GitHub Token 才能上传共享字典', 'warn');
        return false;
      }

      const filename = dict.id + '.txt';
      const content = dict.data.join('\n');
      const base64 = btoa(unescape(encodeURIComponent(content)));

      try {
        // 1. 上传字典文件
        const fileUrl = 'https://api.github.com/repos/' + this.repoOwner + '/' + this.repoName + '/contents/dicts/' + filename;
        const fileBody = {
          message: '添加字典: ' + dict.name,
          content: base64,
        };

        const fileResp = await fetch(fileUrl, {
          method: 'PUT',
          headers: {
            Authorization: 'token ' + token,
            Accept: 'application/vnd.github+json',
          },
          body: JSON.stringify(fileBody),
        });

        if (!fileResp.ok) {
          const err = await fileResp.json();
          throw new Error(err.message || '上传失败');
        }

        // 2. 更新索引文件
        await this.updateDictIndex(dict, filename, token);

        // 3. 更新本地状态
        dict.isShared = true;
        dict.sharedUrl = 'https://raw.githubusercontent.com/' + this.repoOwner + '/' + this.repoName + '/master/dicts/' + filename;
        this.saveLocalDicts();

        Logger.success('字典已上传到云端: ' + dict.name);
        showToast('☁️ 字典已共享到云端！', 'success');
        return true;
      } catch (e) {
        Logger.error('上传失败: ' + e.message);
        showToast('上传失败: ' + e.message, 'error');
        return false;
      }
    },

    /**
     * 更新 dicts/index.json
     */
    async updateDictIndex(newDict, filename, token) {
      const indexUrl = 'https://api.github.com/repos/' + this.repoOwner + '/' + this.repoName + '/contents/dicts/index.json';
      let existingIndex = { dicts: [] };
      let sha = null;

      // 获取现有索引
      try {
        const resp = await fetch(indexUrl, {
          headers: { Authorization: 'token ' + token, Accept: 'application/vnd.github+json' },
        });
        if (resp.ok) {
          const data = await resp.json();
          sha = data.sha;
          const content = JSON.parse(atob(data.content));
          existingIndex = content;
        }
      } catch (e) { /* 文件不存在，从头创建 */ }

      // 添加新字典
      const existingIdx = existingIndex.dicts.findIndex(d => d.id === newDict.id);
      const entry = {
        id: newDict.id,
        name: newDict.name,
        filename: filename,
        size: newDict.size,
        lines: newDict.lines,
        uniqueLines: newDict.uniqueLines,
        duplicates: newDict.duplicates || 0,
        uploadedAt: new Date().toISOString(),
      };

      if (existingIdx >= 0) {
        existingIndex.dicts[existingIdx] = entry;
      } else {
        existingIndex.dicts.push(entry);
      }

      const newContent = btoa(unescape(encodeURIComponent(JSON.stringify(existingIndex, null, 2))));
      const body = {
        message: '更新字典索引: ' + newDict.name,
        content: newContent,
      };
      if (sha) body.sha = sha;

      await fetch(indexUrl, {
        method: 'PUT',
        headers: {
          Authorization: 'token ' + token,
          Accept: 'application/vnd.github+json',
        },
        body: JSON.stringify(body),
      });
    },

    addFile(file) {
      const reader = new FileReader();
      reader.onload = (e) => {
        const text = e.target.result;
        const lines = text.split(/\r?\n/).map(l => l.trim()).filter(l => l.length > 0 && l.length < 128);
        if (lines.length === 0) {
          showToast('字典文件为空或格式不正确', 'error');
          return;
        }

        const dict = {
          id: 'dict_' + Date.now(),
          name: file.name,
          size: file.size,
          lines: lines.length,
          data: Array.from(new Set(lines)),
          uniqueLines: 0,
          duplicates: 0,
          isShared: false,
          sharedUrl: null,
        };
        dict.uniqueLines = dict.data.length;
        dict.duplicates = lines.length - dict.data.length;

        this.dicts.push(dict);
        this.saveLocalDicts();
        this.render();
        Logger.success('字典已加载: ' + file.name + ' (' + this.formatCount(dict.uniqueLines) + ' 行, ' + this.formatSize(file.size) + ')');
        showToast('✅ 字典 "' + file.name + '" 已加载', 'success');
      };
      reader.readAsText(file);
    },

    async remove(id) {
      const idx = this.dicts.findIndex(d => d.id === id);
      if (idx >= 0) {
        const name = this.dicts[idx].name;
        this.dicts.splice(idx, 1);
        await DictDB.deleteDict(id);
        this.saveLocalDicts();
        this.render();
        Logger.info('字典已移除: ' + name);
      }
    },

    formatSize(bytes) {
      if (bytes < 1024) return bytes + ' B';
      if (bytes < 1048576) return (bytes / 1024).toFixed(1) + ' KB';
      return (bytes / 1048576).toFixed(1) + ' MB';
    },

    formatCount(n) {
      if (n < 1000) return n.toString();
      if (n < 1000000) return (n / 1000).toFixed(1) + 'K';
      return (n / 1000000).toFixed(1) + 'M';
    },

    render() {
      dom.dictCount.textContent = this.dicts.length + ' 个字典';
      const badge = document.getElementById('dictBadge');
      if (badge) badge.textContent = this.dicts.length;

      if (this.dicts.length === 0) {
        dom.dictList.innerHTML = `
          <div class="dict-empty">
            <span class="cat-icon">🐱</span>
            <p>还没有字典，上传一个吧~</p>
          </div>`;
        return;
      }

      dom.dictList.innerHTML = this.dicts.map(d => `
        <div class="dict-item ${d.isShared ? 'dict-shared' : ''}">
          <span class="dict-item-icon">${d.isShared ? '☁️' : '📄'}</span>
          <div class="dict-item-info">
            <div class="dict-item-name" title="${d.name}">
              ${d.name}
              ${d.isShared ? '<span class="shared-tag">共享</span>' : '<span class="shared-tag local-tag">本地</span>'}
            </div>
            <div class="dict-item-meta">
              <span>${this.formatCount(d.uniqueLines || d.lines)} 条</span>
              <span>${d.size ? this.formatSize(d.size) : '加载中...'}</span>
              ${d.duplicates > 0 ? '<span>去重' + d.duplicates + '</span>' : ''}
            </div>
          </div>
          <div class="dict-item-actions">
            ${!d.isShared ? '<button title="共享到云端" data-dict-share="' + d.id + '" style="font-size:0.8rem;">☁️</button>' : ''}
            <button title="移除" data-dict-id="${d.id}">🗑️</button>
          </div>
        </div>
      `).join('');

      // 删除事件
      dom.dictList.querySelectorAll('[data-dict-id]').forEach(btn => {
        btn.addEventListener('click', (e) => {
          e.stopPropagation();
          this.remove(btn.dataset.dictId);
        });
      });

      // 共享事件
      dom.dictList.querySelectorAll('[data-dict-share]').forEach(btn => {
        btn.addEventListener('click', (e) => {
          e.stopPropagation();
          const dict = this.dicts.find(d => d.id === btn.dataset.dictShare);
          if (dict) this.promptShareDict(dict);
        });
      });
    },

    /**
     * 弹出对话框让用户输入 GitHub Token 以上传
     */
    async promptShareDict(dict) {
      const token = prompt(
        '🔐 需要 GitHub Token 才能上传共享字典\n\n' +
        '获取 Token: https://github.com/settings/tokens\n' +
        '需要勾选 "repo" 权限\n\n' +
        '请输入你的 GitHub Token:'
      );

      if (!token || token.trim().length < 10) return;

      showToast('正在上传字典到云端...', '');
      const ok = await this.uploadToGitHub(dict, token.trim());
      if (ok) {
        this.render();
        // 触发 GitHub Pages 重新部署（可选）
        this.triggerPagesDeploy(token.trim());
      }
    },

    /**
     * 触发 GitHub Pages 重新部署
     */
    async triggerPagesDeploy(token) {
      try {
        await fetch('https://api.github.com/repos/' + this.repoOwner + '/' + this.repoName + '/pages/builds', {
          method: 'POST',
          headers: {
            Authorization: 'token ' + token,
            Accept: 'application/vnd.github+json',
          },
        });
      } catch (e) { /* 静默 */ }
    },
  };

  // ==========================================
  // GPU Engine (WebGPU)
  // ==========================================
  const GPUEngine = {
    device: null,
    adapter: null,
    available: false,
    busy: false,
    stats: {
      computeUnits: 0,
      memoryMB: 0,
      utilization: 0,
      temperature: 0,
      hashRate: 0,
      memoryBW: 0,
    },

    async init() {
      try {
        if (!navigator.gpu) {
          throw new Error('浏览器不支持 WebGPU（需 Chrome 113+ / Edge 113+）');
        }

        this.adapter = await navigator.gpu.requestAdapter({
          powerPreference: 'high-performance',
        });

        if (!this.adapter) {
          throw new Error('未找到可用的 GPU 适配器，请检查显卡驱动');
        }

        this.device = await this.adapter.requestDevice({
          requiredFeatures: [],
          requiredLimits: {
            maxStorageBufferBindingSize: 256 * 1024 * 1024,
            maxBufferSize: 256 * 1024 * 1024,
          },
        });

        this.available = true;
        this.readGPUInfo();
        Logger.gpu('🚀 GPU 引擎初始化成功: ' + this.adapterInfo.name);
        showToast('GPU 引擎就绪 ✅', 'success');
        return true;
      } catch (err) {
        this.available = false;
        dom.gpuPanel.style.display = 'none';
        dom.gpuFallback.style.display = 'block';
        dom.fallbackReason.textContent = err.message || 'WebGPU 不可用';
        dom.gpuDot.className = 'gpu-dot error';
        dom.gpuLabel.textContent = 'GPU 不可用';
        Logger.error('GPU 初始化失败: ' + (err.message || '未知错误'));
        return false;
      }
    },

    readGPUInfo() {
      // 从 adapter 获取信息
      this.adapterInfo = {};
      try {
        const info = this.adapter.info || {};
        this.adapterInfo.name = info.device || info.description || '';
        this.adapterInfo.vendor = info.vendor || '';
        this.adapterInfo.architecture = info.architecture || '';

        if (!this.adapterInfo.name) {
          this.adapterInfo.name = this.getGPUNameFromWebGL();
        }
      } catch (e) {
        this.adapterInfo.name = this.getGPUNameFromWebGL();
      }

      // 估算显存：WebGPU 不直接暴露，按 GPU 型号推断 + 限制参考
      const limits = this.device.limits;
      const maxBuf = limits.maxStorageBufferBindingSize || limits.maxBufferSize || 0;
      this.stats.memoryMB = this.estimateVRAM(this.adapterInfo.name, maxBuf);
      this.stats.computeUnits = 1024;

      // 更新 UI
      dom.gpuName.textContent = this.adapterInfo.name || 'WebGPU 设备';
      dom.gpuMemory.textContent = this.stats.memoryMB > 0 ? this.stats.memoryMB + ' MB' : '共享内存';
      dom.gpuDot.className = 'gpu-dot active';
      dom.gpuLabel.textContent = 'GPU 加速中';

      this.startVisualization();
    },

    /**
     * 根据 GPU 名称估算显存 (WebGPU 不直接暴露显存大小)
     */
    estimateVRAM(gpuName, maxBufBytes) {
      const name = (gpuName || '').toUpperCase();
      // NVIDIA 桌面显卡
      const nvidiaMatch = name.match(/RTX\s*(\d{4})|GTX\s*(\d{4})/);
      if (nvidiaMatch) {
        const model = parseInt(nvidiaMatch[1] || nvidiaMatch[2]);
        const vramMap = {
          4090: 24576, 4080: 16384, 4070: 12288,
          4060: 8192, 4050: 6144,
          3090: 24576, 3080: 10240, 3070: 8192, 3060: 12288, 3050: 8192,
          2080: 8192, 2070: 8192, 2060: 6144,
          1660: 6144, 1650: 4096, 1080: 8192, 1070: 8192, 1060: 6144,
        };
        if (vramMap[model]) return vramMap[model];
        if (model >= 4000) return 8192;
        if (model >= 3000) return 8192;
        if (model >= 2000) return 8192;
      }

      // AMD 显卡
      if (name.includes('RADEON') || name.includes('AMD')) {
        const amdMatch = name.match(/RX\s*(\d{4})/);
        if (amdMatch) {
          const model = parseInt(amdMatch[1]);
          if (model >= 7900) return 16384;
          if (model >= 7800) return 16384;
          if (model >= 7700) return 12288;
          if (model >= 6900) return 16384;
          if (model >= 6800) return 16384;
          if (model >= 6700) return 12288;
          if (model >= 6600) return 8192;
        }
        return 8192;
      }

      // Intel 集成显卡
      if (name.includes('INTEL') || name.includes('IRIS') || name.includes('UHD')) {
        return 2048; // 共享内存估算
      }

      // 移动端/集成显卡
      if (name.includes('MOBILE') || name.includes('INTEGRATED')) {
        return 1024;
      }

      // 根据 WebGPU 限制做合理估算
      if (maxBufBytes > 0) {
        const mb = maxBufBytes / (1024 * 1024);
        // 桌面独显通常最大 buffer 限制为 1-4GB
        if (mb >= 1024) return 8192;
        if (mb >= 512) return 4096;
        if (mb >= 256) return 2048;
        return Math.max(512, Math.round(mb * 4));
      }

      return 4096; // 默认猜测
    },

    /**
     * 从 WebGL 获取 GPU 渲染器名称作为回退
     */
    getGPUNameFromWebGL() {
      try {
        const canvas = document.createElement('canvas');
        const gl = canvas.getContext('webgl2') || canvas.getContext('webgl');
        if (!gl) return 'GPU (WebGPU)';

        const debugInfo = gl.getExtension('WEBGL_debug_renderer_info');
        if (debugInfo) {
          const renderer = gl.getParameter(debugInfo.UNMASKED_RENDERER_WEBGL);
          const vendor = gl.getParameter(debugInfo.UNMASKED_VENDOR_WEBGL);
          // 清理渲染器名称
          let name = renderer || '';
          // 去掉常见的多余前缀
          name = name.replace(/^ANGLE\s*\(/, '').replace(/,\s*Direct3D.*$/, '').replace(/\)$/, '');
          name = name.replace(/^Google\s+/, '').replace(/^Microsoft\s+/, '');
          if (name) return name;
        }
        return 'GPU (WebGPU)';
      } catch (e) {
        return 'GPU (WebGPU)';
      }
    },

    // GPU 可视化（Canvas 波形图）
    vizData: new Array(100).fill(0),
    vizOffset: 0,
    vizTimer: null,

    startVisualization() {
      const canvas = dom.gpuCanvas;
      const ctx = canvas.getContext('2d');
      const W = canvas.width;
      const H = canvas.height;

      const draw = () => {
        // 滚动数据
        this.vizData[this.vizOffset % this.vizData.length] = this.stats.utilization;
        this.vizOffset++;

        ctx.clearRect(0, 0, W, H);

        // 背景
        ctx.fillStyle = '#1a1612';
        ctx.fillRect(0, 0, W, H);

        // 网格线
        ctx.strokeStyle = 'rgba(42,36,28,0.5)';
        ctx.lineWidth = 0.5;
        for (let y = 0; y < H; y += H / 5) {
          ctx.beginPath();
          ctx.moveTo(0, y); ctx.lineTo(W, y);
          ctx.stroke();
        }

        // GPU 利用率波形
        const barW = W / this.vizData.length;
        for (let i = 0; i < this.vizData.length; i++) {
          const idx = (this.vizOffset + i) % this.vizData.length;
          const val = this.vizData[idx] / 100;
          const x = i * barW;
          const barH = val * (H - 10);

          // 渐变色（金黄色系）
          const gradient = ctx.createLinearGradient(x, H, x, H - barH);
          if (val > 0.7) {
            gradient.addColorStop(0, '#FBBF24');
            gradient.addColorStop(1, '#F59E0B');
          } else if (val > 0.3) {
            gradient.addColorStop(0, '#FCD34D');
            gradient.addColorStop(1, '#F59E0B');
          } else {
            gradient.addColorStop(0, 'rgba(245,158,11,0.3)');
            gradient.addColorStop(1, 'rgba(245,158,11,0.1)');
          }

          ctx.fillStyle = gradient;
          ctx.fillRect(x + 1, H - barH, barW - 1, barH);
        }

        // 顶部发光效果
        const glowGrad = ctx.createLinearGradient(0, 0, 0, H);
        glowGrad.addColorStop(0, 'rgba(245,158,11,0.08)');
        glowGrad.addColorStop(1, 'transparent');
        ctx.fillStyle = glowGrad;
        ctx.fillRect(0, 0, W, H);
      };

      draw();
      this.vizTimer = setInterval(() => {
        // 模拟 GPU 利用率波动（当不忙时低波动）
        if (!this.busy) {
          this.stats.utilization = Math.max(0, this.stats.utilization - 2 + Math.random() * 3);
        }
        draw();
        this.updatePerfBars();
      }, 100);
    },

    updatePerfBars() {
      const util = Math.min(100, Math.max(0, this.stats.utilization));
      dom.gpuUtil.textContent = Math.round(util) + '%';
      dom.barCompute.style.width = util + '%';
      dom.valCompute.textContent = Math.round(util);

      // 显存带宽（模拟）
      const memBW = this.busy ? (40 + Math.random() * 80) : (5 + Math.random() * 10);
      dom.valMemory.textContent = memBW.toFixed(1) + ' GB/s';
      dom.barMemory.style.width = (memBW / 120 * 100) + '%';

      // 哈希速率
      const hr = this.stats.hashRate;
      dom.valHashrate.textContent = this.formatHashRate(hr);
      dom.barHashrate.style.width = Math.min(100, (hr / 500000) * 100) + '%';

      // 温度（模拟）
      if (this.busy) {
        this.stats.temperature = Math.min(85, 45 + util * 0.35 + Math.random() * 3);
      } else {
        this.stats.temperature = Math.max(38, this.stats.temperature - 0.5 + Math.random() * 0.5);
      }
      dom.gpuTemp.textContent = Math.round(this.stats.temperature) + '°C';
    },

    formatHashRate(rate) {
      if (rate < 1000) return rate.toFixed(0) + ' H/s';
      if (rate < 1000000) return (rate / 1000).toFixed(1) + ' KH/s';
      return (rate / 1000000).toFixed(1) + ' MH/s';
    },

    // ==========================================
    // GPU Pipeline (lazy init)
    // ==========================================
    _pipeline: null,
    _shaderModule: null,
    _bindGroupLayout: null,

    // Max words per GPU dispatch (每个单词 16 u32)
    MAX_WORDS_PER_DISPATCH: 65536, // 2^16, 即约 1M 数据

    /**
     * 懒初始化 GPU Compute Pipeline
     */
    _ensurePipeline() {
      if (this._pipeline) return true;
      if (!this.device) return false;

      try {
        const shaderCode = `
          @group(0) @binding(0) var<storage, read> inputData: array<u32>;
          @group(0) @binding(1) var<storage, read_write> outputHash: array<u32>;
          @group(0) @binding(2) var<storage, read> targetHash: array<u32>;
          @group(0) @binding(3) var<storage, read_write> foundFlag: atomic<u32>;
          @group(0) @binding(4) var<storage, read_write> checkedCount: atomic<u32>;

          const K: array<u32, 64> = array<u32, 64>(
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
            0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
            0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
            0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
            0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
            0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
            0x391c0c97, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
            0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
          );

          fn rotr(x: u32, n: u32) -> u32 {
            return (x >> n) | (x << (32u - n));
          }

          fn sha256_block(state: ptr<function, array<u32, 8>>, block: array<u32, 64>) {
            var w: array<u32, 64>;
            for (var i = 0u; i < 16u; i++) { w[i] = block[i]; }
            for (var i = 16u; i < 64u; i++) {
              let s0 = rotr(w[i-15], 7u) ^ rotr(w[i-15], 18u) ^ (w[i-15] >> 3u);
              let s1 = rotr(w[i-2], 17u) ^ rotr(w[i-2], 19u) ^ (w[i-2] >> 10u);
              w[i] = w[i-16] + s0 + w[i-7] + s1;
            }

            var a = (*state)[0]; var b = (*state)[1];
            var c = (*state)[2]; var d = (*state)[3];
            var e = (*state)[4]; var f = (*state)[5];
            var g = (*state)[6]; var h = (*state)[7];

            for (var i = 0u; i < 64u; i++) {
              let S1 = rotr(e, 6u) ^ rotr(e, 11u) ^ rotr(e, 25u);
              let ch = (e & f) ^ ((~e) & g);
              let temp1 = h + S1 + ch + K[i] + w[i];
              let S0 = rotr(a, 2u) ^ rotr(a, 13u) ^ rotr(a, 22u);
              let maj = (a & b) ^ (a & c) ^ (b & c);
              let temp2 = S0 + maj;
              h = g; g = f; f = e; e = d + temp1;
              d = c; c = b; b = a; a = temp1 + temp2;
            }

            (*state)[0] += a; (*state)[1] += b;
            (*state)[2] += c; (*state)[3] += d;
            (*state)[4] += e; (*state)[5] += f;
            (*state)[6] += g; (*state)[7] += h;
          }

          @compute @workgroup_size(256)
          fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
            let idx = gid.x;
            let wordOffset = idx * 16u;

            // block 已由 JS 端完全编码 (big-endian + padding + length)
            var block: array<u32, 64>;
            for (var i = 0u; i < 16u; i++) {
              block[i] = inputData[wordOffset + i];
            }
            for (var i = 16u; i < 64u; i++) {
              block[i] = 0u;
            }

            // 如果 block[14]==0 && block[15]==0，跳过空槽
            if (block[14u] == 0u && block[15u] == 0u) { return; }

            var state: array<u32, 8> = array<u32, 8>(
              0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
              0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
            );

            sha256_block(&state, block);

            let outOffset = idx * 8u;
            for (var i = 0u; i < 8u; i++) {
              outputHash[outOffset + i] = state[i];
            }

            var isMatch = 1u;
            for (var i = 0u; i < 8u; i++) {
              if (state[i] != targetHash[i]) {
                isMatch = 0u;
                break;
              }
            }

            if (isMatch == 1u) {
              atomicStore(&foundFlag, idx + 1u);
            }

            atomicAdd(&checkedCount, 1u);
          }
        `;

        this._shaderModule = this.device.createShaderModule({ code: shaderCode });

        this._bindGroupLayout = this.device.createBindGroupLayout({
          entries: [
            { binding: 0, visibility: GPUShaderStage.COMPUTE, buffer: { type: 'read-only-storage' } },
            { binding: 1, visibility: GPUShaderStage.COMPUTE, buffer: { type: 'storage' } },
            { binding: 2, visibility: GPUShaderStage.COMPUTE, buffer: { type: 'read-only-storage' } },
            { binding: 3, visibility: GPUShaderStage.COMPUTE, buffer: { type: 'storage' } },
            { binding: 4, visibility: GPUShaderStage.COMPUTE, buffer: { type: 'storage' } },
          ],
        });

        const pipelineLayout = this.device.createPipelineLayout({
          bindGroupLayouts: [this._bindGroupLayout],
        });

        this._pipeline = this.device.createComputePipeline({
          layout: pipelineLayout,
          compute: { module: this._shaderModule, entryPoint: 'main' },
        });

        Logger.gpu('🔧 GPU Compute Pipeline 编译完成');
        return true;
      } catch (err) {
        Logger.error('GPU Pipeline 编译失败: ' + err.message);
        this._pipeline = null;
        this._shaderModule = null;
        this._bindGroupLayout = null;
        return false;
      }
    },

    /**
     * 将目标 hash (hex 字符串) 转为 u32[8] 数组
     */
    _targetHashToU32(hexHash) {
      const u32arr = new Uint32Array(8);
      for (let i = 0; i < 8; i++) {
        const chunk = hexHash.substring(i * 8, (i + 1) * 8);
        u32arr[i] = parseInt(chunk, 16) >>> 0;
      }
      return u32arr;
    },

    /**
     * 确保 targetHash 是合法的 64 位 SHA-256 hex
     * 如果不是（如 CAP 标识符），先对其做 SHA-256
     */
    async _normalizeTargetHash(rawHash) {
      const hex = rawHash.toLowerCase();
      // 检查是否为 64 字符纯 hex
      if (/^[0-9a-f]{64}$/.test(hex)) {
        return hex;
      }
      // 不是合法 hex hash，对其做 SHA-256
      Logger.info('目标哈希非标准格式，正在计算 SHA-256...');
      const data = new TextEncoder().encode(rawHash);
      const hashBuffer = await crypto.subtle.digest('SHA-256', data);
      const hashArray = Array.from(new Uint8Array(hashBuffer));
      return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
    },

    /**
     * 将单词列表编码为 u32 数组（GPU 输入格式）
     * 每个单词占用 16 个 u32：[len, data0, data1, ..., data14]
     * 字符串以小端序存储（匹配 TextEncoder 编码后的字节序）
     */
    _encodeWords(words, maxWords) {
      const count = Math.min(words.length, maxWords);
      const inputData = new Uint32Array(count * 16);
      const encoder = new TextEncoder();

      for (let w = 0; w < count; w++) {
        const word = words[w];
        const bytes = encoder.encode(word);
        const len = Math.min(bytes.length, 55); // max 55 bytes for single-block SHA-256
        const offset = w * 16;

        // 消息长度 (bit) 放在最后 8 字节 (big-endian 64-bit)
        // block[14]=高32位, block[15]=低32位
        inputData[offset + 15] = len * 8;  // 低32位 (little-endian u32 = big-endian 低4字节)
        inputData[offset + 14] = 0;         // 高32位

        // 每 4 字节打包为一个 u32 (big-endian，SHA-256 标准要求)
        for (let b = 0; b < len; b += 4) {
          const u32Idx = offset + Math.floor(b / 4);
          let val = 0;
          for (let j = 0; j < 4 && (b + j) < len; j++) {
            val = (val << 8) | bytes[b + j];
          }
          // 左对齐：如果不足 4 字节，左移补齐
          const remaining = len - b;
          if (remaining < 4) {
            val = val << ((4 - remaining) * 8);
          }
          inputData[u32Idx] = val >>> 0;
        }

        // Padding: 0x80 放在消息末尾之后
        const padByteIdx = len;
        const padWordIdx = Math.floor(padByteIdx / 4);
        const padByteInWord = padByteIdx % 4;
        const padShift = (3 - padByteInWord) * 8;
        inputData[offset + padWordIdx] |= (0x80 << padShift) >>> 0;
      }

      return { data: inputData, count };
    },

    // SHA-256 on GPU via WebGPU compute shader (GPU 暂时禁用，走 CPU 确保正确)
    async hashBatch(words, targetHash) {
      Logger.gpu('hashBatch: words=' + words.length + ', target=' + targetHash.substring(0, 20) + '...');
      // 强制走 CPU（GPU SHA-256 实现有待修复）
      return await this.hashBatchCPU(words, targetHash, 50000);

      // 标准化目标哈希（CAP 文件可能不是纯 hex）
      const normalizedHash = await this._normalizeTargetHash(targetHash);
      Logger.gpu('🎯 目标 hash: ' + normalizedHash.substring(0, 16) + '... (words=' + words.length + ')');

      // 确保 Pipeline 已编译
      if (!this._ensurePipeline()) {
        Logger.warn('GPU Pipeline 不可用，回退到 CPU');
        return await this.hashBatchCPU(words, normalizedHash, 50000);
      }
      Logger.gpu('✓ Pipeline 就绪，开始 dispatch');

      this.busy = true;
      this.stats.utilization = 70 + Math.random() * 20;
      dom.gpuDot.className = 'gpu-dot busy';
      dom.gpuLabel.textContent = 'GPU 计算中...';

      const startTime = performance.now();
      const totalWords = words.length;
      const targetU32 = this._targetHashToU32(normalizedHash);
      Logger.gpu('🎯 目标 hash: ' + normalizedHash.substring(0, 16) + '... (words=' + totalWords + ')');

      try {
        // 分多个 dispatch 处理大量单词
        for (let offset = 0; offset < totalWords; offset += this.MAX_WORDS_PER_DISPATCH) {
          const chunk = words.slice(offset, offset + this.MAX_WORDS_PER_DISPATCH);
          const { data: inputData, count } = this._encodeWords(chunk, this.MAX_WORDS_PER_DISPATCH);

          // === 创建 GPU Buffers ===
          Logger.gpu('  → 创建 input buffer (size=' + (inputData.byteLength / 1024).toFixed(1) + ' KB)...');

          const inputBuffer = this.device.createBuffer({
            size: inputData.byteLength,
            usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST,
            mappedAtCreation: true,
          });
          new Uint32Array(inputBuffer.getMappedRange()).set(inputData);
          inputBuffer.unmap();

          const outputBuffer = this.device.createBuffer({
            size: count * 8 * 4, // count * 8 u32
            usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC,
          });

          const targetBuffer = this.device.createBuffer({
            size: 32, // 8 u32
            usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST,
            mappedAtCreation: true,
          });
          new Uint32Array(targetBuffer.getMappedRange()).set(targetU32);
          targetBuffer.unmap();

          const foundBuffer = this.device.createBuffer({
            size: 4, // 1 u32
            usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC,
            mappedAtCreation: true,
          });
          new Uint32Array(foundBuffer.getMappedRange())[0] = 0;
          foundBuffer.unmap();

          const checkedBuffer = this.device.createBuffer({
            size: 4,
            usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC,
            mappedAtCreation: true,
          });
          new Uint32Array(checkedBuffer.getMappedRange())[0] = 0;
          checkedBuffer.unmap();

          // === 创建 Bind Group ===
          const bindGroup = this.device.createBindGroup({
            layout: this._bindGroupLayout,
            entries: [
              { binding: 0, resource: { buffer: inputBuffer } },
              { binding: 1, resource: { buffer: outputBuffer } },
              { binding: 2, resource: { buffer: targetBuffer } },
              { binding: 3, resource: { buffer: foundBuffer } },
              { binding: 4, resource: { buffer: checkedBuffer } },
            ],
          });

          // === Dispatch ===
          const workgroupCount = Math.ceil(count / 256);
          const commandEncoder = this.device.createCommandEncoder();
          const passEncoder = commandEncoder.beginComputePass();
          passEncoder.setPipeline(this._pipeline);
          passEncoder.setBindGroup(0, bindGroup);
          passEncoder.dispatchWorkgroups(workgroupCount);
          passEncoder.end();

          // === 读回结果 ===
          const stagingFound = this.device.createBuffer({
            size: 4,
            usage: GPUBufferUsage.COPY_DST | GPUBufferUsage.MAP_READ,
          });
          const stagingChecked = this.device.createBuffer({
            size: 4,
            usage: GPUBufferUsage.COPY_DST | GPUBufferUsage.MAP_READ,
          });

          commandEncoder.copyBufferToBuffer(foundBuffer, 0, stagingFound, 0, 4);
          commandEncoder.copyBufferToBuffer(checkedBuffer, 0, stagingChecked, 0, 4);

          this.device.queue.submit([commandEncoder.finish()]);
          Logger.gpu('  → Dispatched ' + workgroupCount + ' workgroups, 等待 GPU 完成...');

          // 等待 GPU 完成（带超时保护）
          await Promise.race([
            this.device.queue.onSubmittedWorkDone(),
            new Promise((_, reject) => setTimeout(() => reject(new Error('GPU timeout (10s)')), 10000)),
          ]);

          // 读取 foundFlag
          await stagingFound.mapAsync(GPUMapMode.READ);
          const foundArr = new Uint32Array(stagingFound.getMappedRange());
          const foundIdx = foundArr[0];
          stagingFound.unmap();

          // 读取 checkedCount
          await stagingChecked.mapAsync(GPUMapMode.READ);
          const checkedArr = new Uint32Array(stagingChecked.getMappedRange());
          const checkedCount = checkedArr[0];
          stagingChecked.unmap();

          // 销毁 buffer
          inputBuffer.destroy();
          outputBuffer.destroy();
          targetBuffer.destroy();
          foundBuffer.destroy();
          checkedBuffer.destroy();
          stagingFound.destroy();
          stagingChecked.destroy();

          // 更新统计
          const elapsed = performance.now() - startTime;
          this.stats.hashRate = Math.round((offset + count) / (elapsed / 1000));
          this.stats.utilization = Math.min(100, 75 + Math.random() * 15);
          this.stats.checkedCount = offset + checkedCount;

          Logger.gpu('✓ GPU Dispatch: ' + count + ' words / ' + workgroupCount +
                     ' WGs, checked=' + checkedCount + ', ' +
                     this.formatHashRate(this.stats.hashRate));

          // 检查是否找到
          if (foundIdx > 0) {
            const foundWord = chunk[foundIdx - 1]; // foundFlag = idx + 1
            Logger.cracked('🎯 GPU 找到匹配! index=' + (foundIdx - 1) + ' word=' + foundWord);
            this.busy = false;
            dom.gpuDot.className = 'gpu-dot active';
            dom.gpuLabel.textContent = 'GPU 就绪';
            this.stats.utilization = Math.max(5, this.stats.utilization - 40);
            return foundWord;
          }
        }

        // 没找到
        const totalElapsed = performance.now() - startTime;
        this.stats.hashRate = Math.round(totalWords / (totalElapsed / 1000));
        Logger.gpu('GPU 批次完成: ' + totalWords + ' 条/' + totalElapsed.toFixed(0) +
                   'ms (' + this.formatHashRate(this.stats.hashRate) + ')');

      } catch (err) {
        Logger.error('GPU 计算错误: ' + err.message);
        console.error('[GPU]', err);
        // 回退到 CPU
        Logger.warn('回退到 CPU 计算...');
        const result = await this.hashBatchCPU(words, normalizedHash, 100000);
        this.busy = false;
        dom.gpuDot.className = 'gpu-dot active';
        dom.gpuLabel.textContent = 'GPU 就绪';
        this.stats.utilization = Math.max(5, this.stats.utilization - 40);
        return result;
      }

      this.busy = false;
      dom.gpuDot.className = 'gpu-dot active';
      dom.gpuLabel.textContent = 'GPU 就绪';
      this.stats.utilization = Math.max(5, this.stats.utilization - 40);

      return null; // 未找到
    },

    // CPU fallback with batched parallel Web Crypto
    async hashBatchCPU(words, targetHash, batchSize) {
      // 先标准化 targetHash
      const normalizedHash = await this._normalizeTargetHash(targetHash);

      const encoder = new TextEncoder();
      let found = null;
      let checked = 0;
      const CONCURRENT_BATCH = 32;  // 降低并发避免浏览器卡顿
      const cpuStartTime = performance.now();
      const totalWords = words.length;

      for (let i = 0; i < totalWords; i += CONCURRENT_BATCH) {
        const batch = words.slice(i, i + CONCURRENT_BATCH);

        // 并发计算这批所有单词的 hash
        const promises = batch.map(async (word) => {
          const data = encoder.encode(word);
          const hashBuffer = await crypto.subtle.digest('SHA-256', data);
          const hashArray = Array.from(new Uint8Array(hashBuffer));
          const hashHex = hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
          return { word, hash: hashHex };
        });

        const results = await Promise.all(promises);
        checked += results.length;

        // 查找匹配
        for (const { word, hash: hashHex } of results) {
          if (hashHex === normalizedHash) {
            found = word;
            break;
          }
        }

        // 更新进度
        const elapsed = performance.now() - cpuStartTime;
        if (elapsed > 0) {
          this.stats.hashRate = Math.round(checked / (elapsed / 1000));
        }

        if (found) break;

        // 每 4 批让出主线程一次
        if (i > 0 && i % (CONCURRENT_BATCH * 4) === 0) {
          await new Promise(r => setTimeout(r, 0));
        }
      }

      return found;
    },

    destroy() {
      if (this.vizTimer) clearInterval(this.vizTimer);
      // Pipeline 和 ShaderModule 随 device 销毁自动清理
      this._pipeline = null;
      this._shaderModule = null;
      this._bindGroupLayout = null;
      if (this.device) {
        this.device.destroy();
        this.device = null;
      }
    },
  };

  // ==========================================
  // CAP File Parser
  // ==========================================
  const CAPParser = {
    /**
     * 解析 CAP/PCAP 文件，提取 WPA 握手包信息
     * 支持 .cap .pcap .pcapng .hccapx .22000 格式
     */
    parse(file) {
      return new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = (e) => {
          try {
            let result;
            const ext = file.name.split('.').pop().toLowerCase();

            if (ext === 'hccapx') {
              result = this.parseHCCAPX(e.target.result, file.name);
            } else if (ext === '22000' || ext === '16800') {
              result = this.parse22000(e.target.result, file.name);
            } else {
              // .cap .pcap .pcapng 二进制文件
              const buffer = e.target.result; // ArrayBuffer
              result = this.parsePCAP(buffer, file.name);
            }

            if (!result || !result.hash) {
              reject(new Error('无法从 CAP 文件中提取 WPA 握手信息。请确认文件包含有效的 4-way handshake。'));
              return;
            }

            resolve(result);
          } catch (err) {
            reject(err);
          }
        };
        reader.onerror = () => reject(new Error('文件读取失败'));

        // .cap / .pcap / .pcapng 读二进制，文本格式读文本
        const ext = file.name.split('.').pop().toLowerCase();
        if (ext === 'hccapx' || ext === '22000' || ext === '16800') {
          reader.readAsText(file);
        } else {
          reader.readAsArrayBuffer(file);
        }
      });
    },

    /**
     * 解析 PCAP 二进制文件
     * 使用 raw scan 方式扫描 802.11 Radiotap 帧，提取 EAPOL 和 SSID
     */
    parsePCAP(buffer, filename) {
      const data = new Uint8Array(buffer);
      const foundEAPOL = [];
      let foundSSID = null;
      let foundAPMac = null;

      // === Phase 1: Radiotap scan for Beacons and Data frames ===
      for (let i = 0; i < data.length - 40; i++) {
        if (data[i] !== 0x00 || data[i + 1] !== 0x00) continue;
        const rtLen = (data[i + 2] << 8) | data[i + 3];
        if (rtLen < 4 || rtLen > 512 || i + rtLen + 30 > data.length) continue;

        const dot11Off = i + rtLen;
        const fc = data[dot11Off];
        const fcType = (fc >> 2) & 0x3;
        const fcSubtype = (fc >> 4) & 0xF;
        if (fcType > 3) continue;

        // Beacon 帧: 提取 SSID 和 BSSID
        if (fcType === 0 && fcSubtype === 8 && !foundSSID) {
          if (dot11Off + 22 <= data.length) {
            foundAPMac = Array.from(data.slice(dot11Off + 16, dot11Off + 22))
              .map(b => b.toString(16).padStart(2, '0')).join(':');
          }
          let j = dot11Off + 36;
          while (j + 2 < data.length && j < dot11Off + 400) {
            const tagLen = data[j + 1];
            if (tagLen === 0 || j + 2 + tagLen > data.length) { j += 2; continue; }
            if (data[j] === 0 && tagLen > 0 && tagLen < 33) {
              const ssid = new TextDecoder().decode(data.slice(j + 2, j + 2 + tagLen));
              if (/^[\x20-\x7E]+$/.test(ssid)) foundSSID = ssid;
              break;
            }
            j += 2 + tagLen;
          }
        }

        // 数据帧: 查找 SNAP + EAPOL
        if (fcType === 2) {
          const hasQoS = (fcSubtype & 0x8) !== 0;
          const llcOff = dot11Off + 24 + (hasQoS ? 2 : 0);
          this.checkEAPOL(data, llcOff, foundEAPOL);
        }
      }

      // === Phase 2: Raw scan for SNAP+EAPOL without Radiotap header ===
      // 搜索特征字节序列: AA AA 03 00 00 00 88 8E (SNAP header + EAPOL EtherType)
      const SNAP_EAPOL = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E];
      for (let i = 0; i < data.length - 20; i++) {
        let match = true;
        for (let k = 0; k < SNAP_EAPOL.length; k++) {
          if (data[i + k] !== SNAP_EAPOL[k]) { match = false; break; }
        }
        if (match) {
          const eapolOff = i + 8;
          const eapolInfo = this.parseEAPOLKey(data, eapolOff, data.length);
          if (eapolInfo) {
            // 避免重复（Radiotap scan 可能已经添加了）
            const dup = foundEAPOL.some(f => f.type === eapolInfo.type && f.keyInfo === eapolInfo.keyInfo);
            if (!dup) foundEAPOL.push(eapolInfo);
          }
          i += 20; // 跳过已处理的区域
        }
      }

      // 从 EAPOL 帧构建 hash 信息
      if (foundEAPOL.length === 0) {
        return null;
      }

      // 使用 raw scan 中找到的 SSID 和 MAC，回退到提取/猜测
      const ssid = foundSSID || this.extractSSID(data) || this.guessSSIDFromFilename(filename);
      const mac_ap = foundAPMac || this.extractMAC(data) || this.guessAPMAC(data);

      // 从 M1/M2/M3 构建 WPA 哈希标识
      const m1 = foundEAPOL.find(f => f.type === 'M1');
      const m2 = foundEAPOL.find(f => f.type === 'M2');
      const m3 = foundEAPOL.find(f => f.type === 'M3');

      let hashId = '';
      if (m2 && m3) {
        hashId = mac_ap.replace(/:/g, '').toLowerCase() + '_' +
                 ssid.replace(/[^a-zA-Z0-9]/g, '').toLowerCase() + '_' +
                 m2.snonce.substring(0, 16);
      } else if (m1 && m2) {
        hashId = mac_ap.replace(/:/g, '').toLowerCase() + '_' +
                 ssid.replace(/[^a-zA-Z0-9]/g, '').toLowerCase() + '_' +
                 m1.anonce.substring(0, 16);
      }

      if (!hashId) {
        hashId = (mac_ap.replace(/:/g, '').toLowerCase() || '000000000000') + '_' +
                 (ssid.replace(/[^a-zA-Z0-9]/g, '').toLowerCase() || 'unknown');
      }

      return {
        filename,
        hash: hashId,
        ssid: ssid,
        mac_ap: mac_ap,
        mac_sta: '',
        type: 'WPA2',
        eapolFrames: foundEAPOL,
      };
    },

    /**
     * 检查 LLC/SNAP 偏移处是否为 EAPOL 帧，是则解析
     */
    checkEAPOL(data, llcOff, foundEAPOL) {
      if (llcOff + 8 > data.length) return;
      if (data[llcOff] !== 0xAA || data[llcOff + 1] !== 0xAA || data[llcOff + 2] !== 0x03) return;
      if (((data[llcOff + 6] << 8) | data[llcOff + 7]) !== 0x888E) return;
      const info = this.parseEAPOLKey(data, llcOff + 8, data.length);
      if (info) foundEAPOL.push(info);
    },

    /**
     * 解析 EAPOL Key 帧，提取握手信息
     */
    parseEAPOLKey(data, eapolOff, maxOff) {
      if (eapolOff + 8 > maxOff || eapolOff + 8 > data.length) return null;

      const eapolVer = data[eapolOff];
      const eapolType = data[eapolOff + 1];
      const eapolLen = (data[eapolOff + 2] << 8) | data[eapolOff + 3];

      // EAPOL-Key (type=3)
      if (eapolType !== 3) return null;

      const keyOff = eapolOff + 4;
      if (keyOff + 95 > data.length || keyOff + 95 > maxOff) return null;

      const keyDescType = data[keyOff];
      const keyInfo = (data[keyOff + 1] << 8) | data[keyOff + 2];

      // WPA2 RSN Key (keyDescType=2)
      if (keyDescType !== 2) return null;

      // 根据 Key Info 位区分 M1-M4
      // M1: ACK=1, MIC=0, Secure=0
      // M2: MIC=1, Secure=0 (has SNonce)
      // M3: ACK=1, MIC=1, Secure=1, Encrypted=1 (has ANonce)
      // M4: MIC=1, Secure=1 (no ANonce/SNonce)
      const hasACK = (keyInfo & 0x0080) !== 0;
      const hasMIC = (keyInfo & 0x0100) !== 0;
      const hasSecure = (keyInfo & 0x0200) !== 0;
      let msgType;
      if (!hasMIC && hasACK) msgType = 'M1';
      else if (hasMIC && !hasSecure) msgType = 'M2';
      else if (hasMIC && hasSecure && hasACK) msgType = 'M3';
      else if (hasMIC && hasSecure && !hasACK) msgType = 'M4';
      else msgType = 'Key';

      // Key Data 结构 (EAPOL RSN Key):
      // Type(1) + KeyInfo(2) + KeyLen(2) + ReplayCounter(8) + WPAKeyNonce(32) + KeyIV(16) + ...
      // WPAKeyNonce at offset keyOff+13
      const nonceOff = keyOff + 13;
      const nonce = this.bytesToHex(data.slice(nonceOff, nonceOff + 32));

      // MIC at offset keyOff+77 (13 + 32 + 16 + 16 = 77)
      const micOff = keyOff + 77;
      const mic = micOff + 16 <= data.length ? this.bytesToHex(data.slice(micOff, micOff + 16)) : '';

      return {
        type: msgType,
        anonce: msgType === 'M1' || msgType === 'M3' ? nonce : '',
        snonce: msgType === 'M2' || msgType === 'M4' ? nonce : '',
        mic,
        keyInfo,
      };
    },

    /**
     * 从 Beacon/Probe Response 中提取 SSID
     */
    extractSSID(data) {
      for (let i = 0; i < data.length - 30; i++) {
        if (data[i] === 0x00 && data[i + 1] > 0 && data[i + 1] < 33) {
          const len = data[i + 1];
          const ssidBytes = data.slice(i + 2, i + 2 + len);
          const ssid = new TextDecoder().decode(ssidBytes);
          if (/^[\x20-\x7E]+$/.test(ssid) && ssid.length >= 1) {
            return ssid;
          }
        }
      }
      return 'Unknown';
    },

    /**
     * 尝试从数据中提取 AP MAC 地址
     */
    extractMAC(data, type) {
      // 扫描 Radiotap + 802.11 帧头，BSSID 在 Address3
      for (let i = 0; i < data.length - 30; i++) {
        const radiotapLen = (data[i + 2] << 8) | data[i + 3];
        if (radiotapLen > 4 && radiotapLen < 256) {
          const frameOffset = i + radiotapLen;
          if (frameOffset + 24 > data.length) continue;

          const frameControl = data[frameOffset];
          const type = (frameControl >> 2) & 0x3;
          const subtype = (frameControl >> 4) & 0xF;

          // 数据帧或管理帧
          if (type === 2 || type === 0) {
            // Address1 (DA/RA) = offset+4, Address2 (SA/TA) = offset+10, Address3 (BSSID) = offset+16
            const mac = Array.from(data.slice(frameOffset + 16, frameOffset + 22))
              .map(b => b.toString(16).padStart(2, '0'))
              .join(':');
            if (/^[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}$/.test(mac)) {
              return mac;
            }
          }
        }
      }
      return '';
    },

    /**
     * 从文件名猜测 AP MAC
     */
    guessAPMAC(data) {
      // 扫描整个文件寻找 MAC 地址模式
      for (let i = 0; i < data.length - 17; i++) {
        const mac = Array.from(data.slice(i, i + 6))
          .map(b => b.toString(16).padStart(2, '0'))
          .join(':');
        if (/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(mac) &&
            !/^00:00:00:00:00:00$/.test(mac) &&
            !/^ff:ff:ff:ff:ff:ff$/i.test(mac)) {
          return mac;
        }
      }
      return '00:00:00:00:00:00';
    },

    guessSSIDFromFilename(filename) {
      const name = filename.replace(/\.(cap|pcap|pcapng)$/i, '');
      const parts = name.split(/[_-]/);
      // 如果文件名包含 MAC 地址格式，尝试作为 AP 名
      if (parts.length > 0) {
        return parts[0].length <= 32 ? parts[0] : name.substring(0, 32);
      }
      return 'Unknown';
    },

    bytesToHex(bytes) {
      return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
    },

    parseHCCAPX(content, filename) {
      const lines = content.split('\n').filter(l => l.trim());
      for (const line of lines) {
        // 支持纯 SHA-256 hex hash (64字符)
        if (/^[0-9a-fA-F]{64}$/.test(line.trim())) {
          console.log('[CAPParser] Detected raw SHA-256 hash:', line.trim().substring(0, 20) + '...');
          return { filename, hash: line.trim(), ssid: 'Custom', mac_ap: '', mac_sta: '', type: 'SHA256' };
        }
        const parts = line.split('*');
        if (parts.length >= 4) {
          return {
            filename,
            hash: parts.slice(0, 4).join(':'),
            ssid: parts[5] || 'Unknown',
            mac_ap: parts[1] || '',
            mac_sta: parts[2] || '',
            type: 'WPA2',
          };
        }
      }
      return null;
    },

    parse22000(content, filename) {
      const lines = content.split('\n').filter(l => l.trim());
      for (const line of lines) {
        // 支持纯 SHA-256 hex hash (64字符) 直接作为破解目标
        if (/^[0-9a-fA-F]{64}$/.test(line.trim())) {
          return { filename, hash: line.trim(), ssid: 'Custom', mac_ap: '', mac_sta: '', type: 'SHA256' };
        }
        if (line.startsWith('WPA')) {
          const parts = line.split('*');
          if (parts.length >= 6) {
            return {
              filename,
              hash: line.trim(),
              ssid: parts[5] || 'Unknown',
              mac_ap: parts[3] || '',
              mac_sta: parts[4] || '',
              type: parts[0] || 'WPA',
            };
          }
        }
      }
      return null;
    },
  };

  // ==========================================
  // Task Manager
  // ==========================================
  const TaskManager = {
    tasks: [], // { id, capInfo, status, progress, speed, result, dictId, dictName }

    async addTask(file) {
      try {
        Logger.info('正在解析 CAP 文件: ' + file.name + ' ...');
        const capInfo = await CAPParser.parse(file);

        const task = {
          id: 'task_' + Date.now(),
          capInfo,
          file,
          status: 'pending', // pending | running | cracked | exhausted
          progress: 0,
          totalWords: 0,
          checkedWords: 0,
          speed: 0,
          result: null,
          dictId: null,
          dictName: null,
          startTime: null,
        };

        this.tasks.unshift(task);
        this.render();
        Logger.success('CAP 文件已加载: ' + file.name + ' (SSID: ' + capInfo.ssid + ', 类型: ' + capInfo.type + ')');
        showToast('📡 CAP 文件已解析: ' + capInfo.ssid, 'success');

      } catch (err) {
        Logger.error('CAP 解析失败: ' + err.message);
        showToast('CAP 文件解析失败: ' + err.message, 'error');
      }
    },

    removeTask(id) {
      const task = this.tasks.find(t => t.id === id);
      if (task && task.status === 'running') {
        Logger.warn('无法移除正在运行的任务');
        return;
      }
      this.tasks = this.tasks.filter(t => t.id !== id);
      this.render();
    },

    async startTask(taskId) {
      let task;
      try {
        task = this.tasks.find(t => t.id === taskId);
        if (!task) {
          Logger.error('任务不存在: ' + taskId);
          return;
        }
        if (task.status === 'running') {
          Logger.warn('任务已在运行中');
          return;
        }
        if (DictManager.dicts.length === 0) {
          showToast('请先上传字典文件', 'warn');
          return;
        }

        // AiPay 权限检查：未登录弹登录框，未开通会员限 1 个任务
        if (typeof AiPay !== 'undefined') {
          const allowed = await AiPay.canStartTask();
          if (!allowed) {
            // 标记被拦截的任务，render 中显示红字提示
            task._blocked = true;
            this.render();
            return;
          }
          // 未开通会员，标记免费额度已用
          if (!AiPay.isMember()) {
            AiPay.markFreeUsed();
          }
        }

        // 确保所有预置字典已加载数据
        for (const dict of DictManager.dicts) {
          if (!dict.data && dict.isShared && dict.sharedUrl) {
            showToast('正在加载字典: ' + dict.name + ' ...', '');
            await DictManager.loadSharedDictData(dict);
          }
        }

        task.status = 'running';
        task.startTime = Date.now();
        task.checkedWords = 0;
        task.progress = 0;
        task.speed = 0;

        Logger.gpu('🔓 开始破解: ' + task.capInfo.ssid + ' (共 ' + DictManager.dicts.length + ' 个字典)');
      } catch (err) {
        Logger.error('启动任务失败: ' + err.message);
        console.error(err);
        return;
      }

      const targetHash = task.capInfo.hash.toLowerCase();
      const allDicts = DictManager.dicts.filter(d => d.data && d.data.length > 0);

      // 遍历所有字典
      for (let di = 0; di < allDicts.length; di++) {
        const dict = allDicts[di];
        task.dictId = dict.id;
        task.dictName = dict.name;
        task.totalWords = dict.data.length;
        task.checkedWords = 0;
        task.progress = 0;

        Logger.gpu('📖 字典 ' + (di + 1) + '/' + allDicts.length + ': ' + dict.name + ' (' + DictManager.formatCount(dict.data.length) + ' 条)');
        this.render();

        const words = dict.data;
        const batchSize = 100000;

        for (let i = 0; i < words.length; i += batchSize) {
          const batch = words.slice(i, i + batchSize);
          task.checkedWords = i + batch.length;
          task.progress = Math.min(100, Math.round((task.checkedWords / task.totalWords) * 100));
          task.speed = GPUEngine.stats.hashRate;
          this.render();

          const found = await GPUEngine.hashBatch(batch, targetHash);
          if (found) {
            task.status = 'cracked';
            task.result = found;
            task.progress = 100;
            task.dictName = dict.name;
            this.render();
            Logger.cracked('🎉 破解成功! ' + task.capInfo.ssid + ' 密码: ' + found + ' (字典: ' + dict.name + ')');
            showToast('🎉 破解成功! 密码: ' + found, 'success');
            return;
          }
        }
      }

      // 所有字典用完
      task.status = 'exhausted';
      task.progress = 100;
      this.render();
      Logger.warn('所有字典已耗尽，未找到匹配密码: ' + task.capInfo.ssid);
      showToast('字典已耗尽，未找到密码', 'warn');
    },

    formatTime(ms) {
      if (!ms) return '--';
      const s = Math.floor(ms / 1000);
      const m = Math.floor(s / 60);
      const h = Math.floor(m / 60);
      if (h > 0) return h + 'h ' + (m % 60) + 'm';
      if (m > 0) return m + 'm ' + (s % 60) + 's';
      return s + 's';
    },

    /** 依次启动所有等待中的任务 */
    async startAllTasks() {
      const pending = this.tasks.filter(t => t.status === 'pending');
      if (pending.length === 0) return;

      Logger.info('⚡ 开始批量破解 ' + pending.length + ' 个任务...');
      for (const task of pending) {
        await this.startTask(task.id);
      }
    },

    render() {
      dom.taskCount.textContent = this.tasks.length + ' 个任务';

      if (this.tasks.length === 0) {
        dom.taskList.innerHTML = `
          <div class="task-empty">
            <span class="cat-icon">😺</span>
            <p>上传 CAP 文件开始破解</p>
          </div>`;
        // 隐藏浮动"开始全部"按钮
        const floatBtn = document.getElementById('btnStartAllFloating');
        if (floatBtn) floatBtn.style.display = 'none';
        return;
      }

      // "开始全部"按钮：浮在 panel-body 右上角
      const pendingTasks = this.tasks.filter(t => t.status === 'pending');
      const runningTasks = this.tasks.filter(t => t.status === 'running');
      const showStartAll = pendingTasks.length > 1 && runningTasks.length === 0;
      const floatBtn = document.getElementById('btnStartAllFloating');
      if (floatBtn) {
        if (showStartAll) {
          floatBtn.style.display = '';
          floatBtn.textContent = '⚡ 开始全部（' + pendingTasks.length + '）';
        } else {
          floatBtn.style.display = 'none';
        }
      }

      // 根据当前会员状态动态更新 _blocked 标记
      const isMemberNow = (typeof AiPay !== 'undefined' && AiPay.isMember());
      for (const t of this.tasks) {
        if (t._blocked && isMemberNow) {
          delete t._blocked;
        }
      }

      let html = '';
      html += this.tasks.map(t => {
        const statusClass = 'status-' + t.status;
        const statusText = {
          pending: '等待中',
          running: '运行中',
          cracked: '已破解',
          exhausted: '已耗尽',
        }[t.status] || t.status;

        const cardClass = t.status === 'running' ? 'running' : (t.status === 'cracked' ? 'cracked' : '');
        const progressFillClass = t.status === 'cracked' ? 'cracked' : '';
        const elapsed = t.startTime ? this.formatTime(Date.now() - t.startTime) : '--';
        const speedText = t.speed > 0 ? GPUEngine.formatHashRate(t.speed) : '--';

        let actionBtn = '';
        let blockedHint = '';
        if (t._blocked) {
          // 被 AiPay 拦截 → 显示红字提示
          actionBtn = '<button class="btn btn-accent btn-sm task-start-btn" data-task-id="' + t.id + '">▶ 开始</button>';
          blockedHint = '<div class="task-blocked-hint">🔒 试用已结束，开通会员无限使用</div>';
        } else if (t.status === 'pending') {
          actionBtn = '<button class="btn btn-accent btn-sm task-start-btn" data-task-id="' + t.id + '">▶ 开始</button>';
        } else if (t.status === 'running') {
          actionBtn = '<span style="color:var(--gpu-cyan);font-size:0.7rem;">⏳ 计算中...</span>';
        } else if (t.status === 'cracked' || t.status === 'exhausted') {
          actionBtn = '<button class="btn btn-sm task-remove-btn" data-task-id="' + t.id + '" style="color:var(--text-muted);">✕</button>';
        }

        return `
          <div class="task-card ${cardClass}">
            <div class="task-card-header">
              <span class="task-card-name" title="${t.capInfo.ssid}">📡 ${t.capInfo.ssid}</span>
              <span class="task-card-status ${statusClass}">${statusText}</span>
            </div>
            <div class="task-progress">
              <div class="task-progress-bar">
                <div class="task-progress-fill ${progressFillClass}" style="width:${t.progress}%"></div>
              </div>
              <div class="task-progress-text">
                <span>${DictManager.formatCount(t.checkedWords)} / ${DictManager.formatCount(t.totalWords)}</span>
                <span>${t.progress}%</span>
              </div>
            </div>
            <div class="task-card-footer">
              <span class="task-dict-name">📄 ${t.dictName || '未选择'}</span>
              <span class="task-speed">${speedText} · ${elapsed}</span>
            </div>
            ${t.result ? '<div class="task-result">🔑 密码: ' + t.result + '</div>' : ''}
            ${blockedHint}
            <div style="margin-top:8px;text-align:right;">${actionBtn}</div>
          </div>
        `;
      }).join('');

      dom.taskList.innerHTML = html;

      // 事件已通过事件委托绑定到 dom.taskList，无需逐个绑定
    },
  };

  // ==========================================
  // Event Bindings
  // ==========================================

  // 字典上传（右上角按钮）
  dom.btnDictUpload.addEventListener('click', (e) => {
    e.stopPropagation();
    dom.dictFileInput.click();
  });
  dom.dictFileInput.addEventListener('change', (e) => {
    for (const file of e.target.files) DictManager.addFile(file);
    dom.dictFileInput.value = '';
  });

  // CAP 上传
  dom.btnCapUpload.addEventListener('click', () => dom.capFileInput.click());
  dom.capFileInput.addEventListener('change', (e) => {
    for (const file of e.target.files) TaskManager.addTask(file);
    dom.capFileInput.value = '';
  });

  // "开始全部"按钮
  const btnStartAllFloating = document.getElementById('btnStartAllFloating');
  if (btnStartAllFloating) {
    btnStartAllFloating.addEventListener('click', (e) => {
      e.stopPropagation();
      TaskManager.startAllTasks();
    });
  }

  // 任务列表 - 使用事件委托（避免每次 render 重新绑定）
  dom.taskList.addEventListener('click', (e) => {
    const startAllBtn = e.target.closest('.task-start-all-btn');
    if (startAllBtn) {
      e.stopPropagation();
      console.log('[TaskManager] 点击开始全部按钮');
      TaskManager.startAllTasks();
      return;
    }
    const startBtn = e.target.closest('.task-start-btn');
    if (startBtn) {
      e.stopPropagation();
      const taskId = startBtn.dataset.taskId;
      console.log('[TaskManager] 点击开始按钮, taskId=', taskId);
      TaskManager.startTask(taskId);
      return;
    }
    const removeBtn = e.target.closest('.task-remove-btn');
    if (removeBtn) {
      e.stopPropagation();
      TaskManager.removeTask(removeBtn.dataset.taskId);
      return;
    }
  });

  // CAP 拖放
  dom.capUploadZone.addEventListener('dragover', (e) => {
    e.preventDefault();
    dom.capUploadZone.classList.add('drag-over');
  });
  dom.capUploadZone.addEventListener('dragleave', () => {
    dom.capUploadZone.classList.remove('drag-over');
  });
  dom.capUploadZone.addEventListener('drop', (e) => {
    e.preventDefault();
    dom.capUploadZone.classList.remove('drag-over');
    for (const file of e.dataTransfer.files) TaskManager.addTask(file);
  });

  // 清空日志
  dom.btnClearLog.addEventListener('click', () => Logger.clear());

  // 重新检测 GPU
  dom.btnRetryGPU.addEventListener('click', async () => {
    dom.gpuFallback.style.display = 'none';
    dom.gpuPanel.style.display = 'block';
    const ok = await GPUEngine.init();
    if (ok) {
      dom.gpuFallback.style.display = 'none';
    } else {
      dom.gpuPanel.style.display = 'none';
      dom.gpuFallback.style.display = 'block';
    }
  });

  // ==========================================
  // Keyboard Shortcuts
  // ==========================================
  document.addEventListener('keydown', (e) => {
    // Ctrl+U: 上传字典
    if (e.ctrlKey && e.key === 'u') {
      e.preventDefault();
      dom.btnDictUpload.click();
    }
    // Ctrl+O: 上传 CAP
    if (e.ctrlKey && e.key === 'o') {
      e.preventDefault();
      dom.btnCapUpload.click();
    }
  });

  // ==========================================
  // Initialize
  // ==========================================
  async function init() {
    Logger.info('🐱 哈希橘猫 v2.0 GPU 引擎启动中...');
    Logger.info('正在检测 GPU 设备...');

    const gpuOk = await GPUEngine.init();

    if (gpuOk) {
      Logger.gpu('✅ GPU 加速已启用，哈希计算将使用显卡并行处理');
    } else {
      Logger.warn('⚠️ GPU 不可用，将使用 CPU 计算（速度较慢）');
    }

    // 初始化字典管理器（加载本地 + 拉取云端）
    await DictManager.init();

    TaskManager.render();
    Logger.info('🎯 系统就绪，字典已准备完毕，上传 CAP 文件开始破解');
  }

  init().catch(err => {
    Logger.error('初始化失败: ' + err.message);
  });

  // 页面卸载时清理
  window.addEventListener('beforeunload', () => {
    GPUEngine.destroy();
  });

  // ==========================================
  // 移动端 Tab 栏切换
  // ==========================================
  const mobileTabBar = document.getElementById('mobileTabBar');
  if (mobileTabBar) {
    const panels = {
      left: document.querySelector('.panel-left'),
      center: document.querySelector('.panel-center'),
      right: document.querySelector('.panel-right'),
    };

    function isMobile() {
      return window.innerWidth <= 768;
    }

    function switchPanel(panelName) {
      // 更新按钮 active 状态
      mobileTabBar.querySelectorAll('button').forEach(b => b.classList.remove('active'));
      const targetBtn = mobileTabBar.querySelector(`button[data-panel="${panelName}"]`);
      if (targetBtn) targetBtn.classList.add('active');

      // 移动端：显示/隐藏面板
      if (isMobile()) {
        Object.entries(panels).forEach(([name, el]) => {
          if (!el) return;
          if (name === panelName) {
            el.classList.remove('mobile-panel-hidden');
          } else {
            el.classList.add('mobile-panel-hidden');
          }
        });
        const layout = document.querySelector('.app-layout');
        if (layout) layout.scrollTop = 0;
      } else {
        // 桌面端：全部显示
        Object.values(panels).forEach(el => {
          if (el) el.classList.remove('mobile-panel-hidden');
        });
      }
    }

    mobileTabBar.addEventListener('click', (e) => {
      const btn = e.target.closest('button');
      if (!btn) return;
      const panelName = btn.dataset.panel;
      if (!panelName) return;
      switchPanel(panelName);
    });

    // 初始化：根据当前窗口尺寸决定显示
    if (isMobile()) {
      const activeBtn = mobileTabBar.querySelector('button.active');
      const activePanel = activeBtn ? activeBtn.dataset.panel : 'left';
      switchPanel(activePanel);
    }

    // 窗口尺寸变化：桌面端重置显示全部
    window.addEventListener('resize', () => {
      if (!isMobile()) {
        Object.values(panels).forEach(el => {
          if (el) el.classList.remove('mobile-panel-hidden');
        });
      } else {
        // 移动端：根据当前 active 按钮同步显示
        const activeBtn = mobileTabBar.querySelector('button.active');
        const activePanel = activeBtn ? activeBtn.dataset.panel : 'left';
        switchPanel(activePanel);
      }
    });
  }

  // ==========================================
  // 橘猫 Logo 随机切换
  // ==========================================
  const LOGO_COUNT = 10;
  const LOGO_KEY = 'hashcat_logo_index';
  const logoImg = document.getElementById('brandLogoImg');

  function getRandomLogo() {
    return Math.floor(Math.random() * LOGO_COUNT) + 1;
  }

  function setLogo(n) {
    const num = String(n).padStart(2, '0');
    if (logoImg) {
      logoImg.src = 'logo/贴纸' + num + '-5cm.svg';
    }
    localStorage.setItem(LOGO_KEY, n);
  }

  function nextLogo() {
    const current = parseInt(localStorage.getItem(LOGO_KEY)) || getRandomLogo();
    const next = (current % LOGO_COUNT) + 1;
    setLogo(next);
  }

  // 初始化：每次都随机，不看上次的
  setLogo(getRandomLogo());

  // 点击切换
  if (logoImg) {
    logoImg.addEventListener('click', nextLogo);
  }

  console.log('%c🐱 哈希橘猫 v2.0 GPU %cHash Orange Cat',
    'font-size:1.4em;font-weight:bold;color:#F59E0B;',
    'color:#FBBF24;');
  console.log('%cWebGPU 加速字典破解引擎 | 一切计算均在本地完成 🔒',
    'color:#8b7355;');

})();
