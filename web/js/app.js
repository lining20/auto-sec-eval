(function () {
  if (!window.Vue) {
    document.body.innerHTML = '<div style="padding:40px;font-family:sans-serif;color:#b91c1c">Vue CDN 加载失败，请检查网络后刷新页面。</div>';
    return;
  }

  const { createApp } = Vue;

  createApp({
    data() {
      return {
        route: { name: 'overview', id: '' },
        projects: [],
        targets: [],
        user: null,
        role: '',
        config: {},
        showModelSettings: false,
        llmForm: { base_url: '', model: 'deepseek-chat', api_key: '', has_key: false, temperature: 0.1, max_tokens: 2048 },
        loginForm: { username: '', password: '' },
        sandboxConfig: {},
        task: null,
        findings: [],
        paths: [],
        logs: [],
        seq: 0,
        selectedFinding: null,
        selectedPath: null,
        showNewProject: false,
        newProject: {
          name: '',
          source_type: 'builtin',
          target_key: 'vulnerable_shop',
          source_ref: ''
        },
        error: '',
        eventSource: null,
        currentStreamTask: '',
        refreshTimer: null,
        stageLabel: {
          recon: '环境侦察',
          code_audit: '源码审计',
          poc_verify: '动态验证',
          exploit_chain: '路径推演',
          report_gen: '报告生成'
        }
      };
    },
    computed: {
      runningCount() {
        return this.projects.filter((item) => item.status === 'running').length;
      },
      completedCount() {
        return this.projects.filter((item) => item.status === 'completed').length;
      },
      totalHigh() {
        return this.projects.reduce(
          (sum, item) => sum + (item.counts.critical || 0) + (item.counts.high || 0),
          0
        );
      },
      taskStages() {
        return this.task ? this.task.stages : [];
      },
      verifiedCount() {
        return this.findings.filter((item) => item.verified).length;
      },
      staticConfirmedCount() {
        return this.findings.filter((item) => !item.verified && item.static_confirmed).length;
      },
      isRunning() {
        return Boolean(this.task && this.task.status === 'running');
      },
      taskStatusText() {
        const map = { created: '已创建', running: '评估中', completed: '评估完成', failed: '执行失败', stopped: '已停止' };
        return map[this.task && this.task.status] || '未知状态';
      },
      latestTaskId() {
        const found = this.projects.find((item) => item.latest_task_id);
        return found ? found.latest_task_id : '';
      },
      taskLink() {
        return '#/workbench/' + (this.route.id || this.latestTaskId);
      },
      reportLink() {
        return '#/report/' + (this.route.id || this.latestTaskId);
      },
      reportUrl() {
        return this.route.id ? '/api/tasks/' + this.route.id + '/report?format=html' : '';
      },
      roleLabel() {
        const map = { auditor: '审计人员', developer: '研发人员', admin: '管理员' };
        return map[this.role] || this.role || '未登录';
      },
      graph() {
        const nodes = [];
        const edges = [];
        const seen = new Set();
        (this.paths || []).forEach((path) => {
          (path.nodes || []).forEach((node) => {
            if (!seen.has(node.id)) {
              seen.add(node.id);
              nodes.push({ ...node, pathId: path.id });
            }
          });
          (path.edges || []).forEach((edge) => edges.push({ ...edge, pathId: path.id }));
        });
        nodes.forEach((node, index) => {
          node.x = 90 + (index % 5) * 120;
          node.y = 80 + Math.floor(index / 5) * 90;
        });
        const byId = Object.fromEntries(nodes.map((node) => [node.id, node]));
        const drawn = edges
          .map((edge) => {
            const source = byId[edge.source];
            const target = byId[edge.target];
            if (!source || !target) return null;
            return { x1: source.x + 78, y1: source.y, x2: target.x - 82, y2: target.y };
          })
          .filter(Boolean);
        return { nodes, edges: drawn };
      }
    },
    created() {
      window.addEventListener('hashchange', this.parseHash);
      this.loadBootstrap()
        .then(() => {
          if (!this.user) return;
          return this.loadProjects().then(() => this.parseHash());
        })
        .catch((error) => {
          this.error = error.message || String(error);
        });
    },
    methods: {
      findingStatus(finding) {
        if (finding.verified) return { cls: 'verified', label: 'Verified' };
        if (finding.static_confirmed) return { cls: 'static-confirmed', label: '静态确认' };
        return { cls: 'unverified', label: 'Unverified' };
      },
      async api(path, options) {
        const response = await fetch(path, options);
        const payload = await response.json().catch(() => ({}));
        if (!response.ok) {
          throw new Error(payload.error || '请求失败: ' + response.status);
        }
        return payload;
      },
      async loadBootstrap() {
        const data = await this.api('/api/bootstrap');
        this.config = data.config;
        this.user = data.user || null;
        this.role = data.role || '';
        this.targets = data.targets || [];
        if (this.config.sandbox) this.sandboxConfig = { ...this.config.sandbox };
      },
      async login() {
        this.error = '';
        try {
          const data = await this.api('/api/auth/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(this.loginForm)
          });
          this.user = data.user;
          this.role = data.user.role;
          this.loginForm.password = '';
          await this.loadProjects();
          this.parseHash();
        } catch (error) {
          this.error = error.message;
        }
      },
      async logout() {
        try {
          await this.api('/api/auth/logout', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
        } catch (error) { /* 忽略登出错误 */ }
        this.user = null;
        this.role = '';
        this.projects = [];
        this.closeStream();
      },
      async openModelSettings() {
        this.error = '';
        try {
          const profile = await this.api('/api/me/llm');
          this.llmForm = { ...profile };
          this.showModelSettings = true;
        } catch (error) {
          this.error = error.message;
        }
      },
      async saveModelSettings() {
        this.error = '';
        try {
          await this.api('/api/me/llm', {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(this.llmForm)
          });
          this.showModelSettings = false;
          this.llmForm.api_key = '';
        } catch (error) {
          this.error = error.message;
        }
      },
      async loadProjects() {
        this.projects = await this.api('/api/projects');
      },
      parseHash() {
        const raw = location.hash.replace(/^#\/?/, '');
        const parts = raw.split('/').filter(Boolean);
        const candidate = parts[0] || 'overview';
        const name = ['overview', 'workbench', 'report', 'config'].includes(candidate)
          ? candidate
          : 'overview';
        this.route = { name, id: parts[1] || '' };
        if (name === 'workbench' && this.route.id) {
          this.ensureStream(this.route.id);
          this.refreshTask();
        } else if (name === 'report' && this.route.id) {
          this.closeStream();
          this.refreshTask();
        } else {
          this.closeStream();
          if (name === 'config') this.loadConfig();
        }
      },
      goWorkbench(taskId) {
        if (taskId) location.hash = '#/workbench/' + taskId;
      },
      goReport(taskId) {
        if (taskId) location.hash = '#/report/' + taskId;
      },
      statusClass(status) {
        return status || 'created';
      },
      statusText(status) {
        const map = { created: '已创建', running: '评估中', completed: '评估完成', failed: '执行失败', stopped: '已停止' };
        return map[status] || status || '未知';
      },
      stageClass(status) {
        return status || 'pending';
      },
      formatTime(timestamp) {
        return new Date(Number(timestamp) * 1000).toTimeString().slice(0, 8);
      },
      async createProject() {
        this.error = '';
        try {
          const sourceRef =
            this.newProject.source_type === 'builtin'
              ? this.newProject.target_key
              : this.newProject.source_ref;
          const result = await this.api('/api/projects', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              name: this.newProject.name,
              source_type: this.newProject.source_type,
              source_ref: sourceRef,
              target_key: this.newProject.target_key
            })
          });
          this.showNewProject = false;
          this.newProject.name = '';
          await this.loadProjects();
          this.goWorkbench(result.task.id);
        } catch (error) {
          this.error = error.message;
        }
      },
      async refreshTask() {
        if (!this.route.id) return;
        try {
          const data = await this.api('/api/tasks/' + this.route.id);
          this.task = data.task;
          this.mergeHistoryLogs((data.task && data.task.logs) || []);
          const [findings, paths] = await Promise.all([
            this.api('/api/tasks/' + this.route.id + '/vulnerabilities'),
            this.api('/api/tasks/' + this.route.id + '/attack_paths')
          ]);
          this.findings = findings;
          this.paths = paths;
          if (this.selectedFinding) {
            this.selectedFinding =
              findings.find((item) => item.id === this.selectedFinding.id) || this.selectedFinding;
          }
        } catch (error) {
          this.error = error.message;
        }
      },
      mergeHistoryLogs(history) {
        if (!Array.isArray(history) || !history.length) return;
        // 同一条日志的实时版与历史版时间戳不同（分别由事件总线与持久化日志各自生成），
        // 因此去重不能用时间戳，改用 stage+message 作为身份。
        const logKey = (l) => (l.stage || 'log') + '|' + (l.message || '');
        const seen = new Set(this.logs.map(logKey));
        const additions = [];
        history.forEach((entry) => {
          const message = entry.message || '';
          const stage = entry.stage || 'log';
          const key = stage + '|' + message;
          if (!message || seen.has(key)) return;
          seen.add(key);
          additions.push({
            seq: entry.seq || 0,
            ts: entry.ts,
            stage: stage,
            level: entry.level || 'info',
            message: message
          });
        });
        if (!additions.length) return;
        this.logs = this.logs.concat(additions).sort((a, b) => (a.ts || 0) - (b.ts || 0));
        if (this.logs.length > 600) this.logs = this.logs.slice(-600);
      },
      scheduleRefresh() {
        if (this.refreshTimer) clearTimeout(this.refreshTimer);
        this.refreshTimer = setTimeout(() => {
          this.refreshTimer = null;
          this.refreshTask();
        }, 180);
      },
      ensureStream(taskId) {
        if (this.eventSource && this.currentStreamTask === taskId) return;
        this.closeStream();
        this.currentStreamTask = taskId;
        this.seq = 0;
        this.logs = [];
        const source = new EventSource('/api/tasks/' + taskId + '/events?seq=' + this.seq);
        const eventTypes = [
          'log', 'stage', 'vulnerability', 'verification', 'verification_summary',
          'finding_summary', 'attack_path', 'report', 'task', 'sandbox', 'recon', 'error'
        ];
        eventTypes.forEach((type) => {
          source.addEventListener(type, (event) => {
            try {
              const payload = JSON.parse(event.data);
              this.seq = payload.seq || this.seq;
              const data = payload.data || {};
              if (data.message) {
                this.logs.push({
                  seq: payload.seq,
                  ts: payload.ts,
                  stage: data.stage || type,
                  level: data.level || 'info',
                  message: data.message
                });
                if (this.logs.length > 600) this.logs = this.logs.slice(-600);
              }
              this.scheduleRefresh();
            } catch (error) {
              console.error('事件解析失败', error);
            }
          });
        });
        source.onerror = () => this.closeStream();
        this.eventSource = source;
      },
      closeStream() {
        if (this.eventSource) this.eventSource.close();
        this.eventSource = null;
        this.currentStreamTask = '';
      },
      async startTask() {
        if (!this.route.id) return;
        try {
          await this.api('/api/tasks/' + this.route.id + '/start', { method: 'POST' });
          this.ensureStream(this.route.id);
        } catch (error) {
          this.error = error.message;
        }
      },
      async stopTask() {
        if (!this.route.id) return;
        try {
          await this.api('/api/tasks/' + this.route.id + '/stop', { method: 'POST' });
          this.scheduleRefresh();
        } catch (error) {
          this.error = error.message;
        }
      },
      selectNode(node) {
        const path = (this.paths || []).find((item) => item.id === node.pathId) || null;
        this.selectedPath = path;
        if (node.vulnerability_id) {
          this.selectedFinding =
            this.findings.find((item) => item.id === node.vulnerability_id) || null;
        }
      },
      async copyPatch() {
        if (!this.selectedFinding) return;
        try {
          await navigator.clipboard.writeText(this.selectedFinding.patch_diff || '');
        } catch (error) {
          this.error = '复制失败，请手动选择补丁文本';
        }
      },
      exportReport(format) {
        if (!this.route.id) return;
        const url = '/api/tasks/' + this.route.id + '/report?format=' + format;
        if (format === 'pdf') window.open(url, '_blank');
        else window.location.href = url;
      },
      async loadConfig() {
        if (this.role !== 'admin') return;
        this.sandboxConfig = await this.api('/api/config/sandbox');
      },
      async saveSandboxConfig() {
        try {
          this.sandboxConfig = await this.api('/api/config/sandbox', {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(this.sandboxConfig)
          });
          this.config.sandbox = this.sandboxConfig;
        } catch (error) {
          this.error = error.message;
        }
      }
    }
  }).mount('#app');
})();
