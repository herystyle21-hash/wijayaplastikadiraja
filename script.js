(function () {
  'use strict';

  /* =========================================================================
     1. IMMUTABLE STORE DATA
     ========================================================================= */
  const STORE_DATA = Object.freeze({
    whatsappNumber: '6283896790781',
    shopeeUrl: 'https://s.shopee.co.id/8AY3bfyCP0',
    categories: Object.freeze([
      { id: 'semua', label: 'Semua Item' },
      { id: 'kresek', label: 'Kantong Kresek' },
      { id: 'kemasan', label: 'Kemasan Makanan & Minuman' },
      { id: 'perlengkapan', label: 'Perlengkapan Toko' },
      { id: 'agen', label: 'Agen Mandiri (BPNT & PKH)' }
    ]),
    defaultAnnouncements: Object.freeze([
      {
        id: 'ann-1',
        tag: 'Info Bansos',
        date: 'Layanan Prioritas',
        title: 'Pencairan Dana Bansos BPNT & PKH',
        body: 'Loket Agen Mandiri memprioritaskan pengecekan saldo KKS dan penarikan tunai BPNT serta PKH dengan proses cepat dan transparan.'
      },
      {
        id: 'ann-2',
        tag: 'Stok Barang',
        date: 'Tersedia Lengkap',
        title: 'Stok Gelas Cup, Thinwall & Kresek',
        body: 'Tersedia ukuran lengkap untuk kebutuhan warung makan, es teh, jajanan pasar, maupun pembelian partai besar.'
      },
      {
        id: 'ann-3',
        tag: 'Jadwal Toko',
        date: 'Buka Pagi',
        title: 'Buka Mulai Pukul 05.30 WIB',
        body: 'Melayani pedagang pasar dan kebutuhan pagi hari sejak pukul 05.30 WIB setiap hari.'
      }
    ]),
    catalog: Object.freeze([
      {
        id: 'agen-bansos',
        category: 'agen',
        badge: 'Prioritas Utama',
        title: 'Agen Mandiri — Bansos BPNT & PKH',
        subtitle: 'Layanan khusus pencairan dana bantuan sosial BPNT (Bantuan Pangan Non-Tunai) dan PKH (Program Keluarga Harapan).',
        specs: [
          'Prioritas utama untuk Keluarga Penerima Manfaat (KPM) BPNT & PKH',
          'Cek saldo kartu KKS dan pencairan tunai langsung di loket toko',
          'Wajib membawa kartu KKS asli dan identitas pendamping bila diperlukan'
        ]
      },
      {
        id: 'kresek-hd',
        category: 'kresek',
        badge: 'Grosir & Ecer',
        title: 'Kantong Kresek HD Hitam & Warna',
        subtitle: 'Kantong belanja kuat dan ulet untuk warung sembako, toko kelontong, dan kebutuhan hajatan.',
        specs: [
          'Ukuran tersedia: 15, 19, 24, 28, 35, hingga ukuran jumbo 40 & 50',
          'Pilihan warna: Hitam, Putih Susu, Merah, dan Kuning',
          'Tersedia pembelian ecer per pack maupun grosir per ikat/bal'
        ]
      },
      {
        id: 'plastik-pp-pe',
        category: 'kemasan',
        badge: 'Food Grade',
        title: 'Plastik PP Bening & PE Gula / Es',
        subtitle: 'Plastik kemasan bening mengkilap untuk snack kering serta plastik PE lentur tahan dingin.',
        specs: [
          'Ketebalan lengkap: 02, 03, 05, hingga 08 micron',
          'Ukuran mulai 6x10 cm, 10x20 cm, 12x25 cm, 15x30 cm, hingga 20x35 cm',
          'Cocok untuk kerupuk, lanting, gula pasir, minyak, dan es batu'
        ]
      },
      {
        id: 'gelas-cup',
        category: 'kemasan',
        badge: 'Best Seller',
        title: 'Gelas Cup Plastik & Tutup (Datar / Cembung)',
        subtitle: 'Gelas minuman higienis untuk usaha es teh, jus buah, kopi, dan minuman kekinian.',
        specs: [
          'Ukuran cup: 10oz, 12oz, 14oz, 16oz, 18oz, hingga 22oz jumbo',
          'Tersedia pilihan ketebalan standar maupun tebal (bisa untuk cup sealer)',
          'Dijual per slop (isi 50 pcs) atau per dus karton'
        ]
      },
      {
        id: 'thinwall-box',
        category: 'kemasan',
        badge: 'Kemasan Makanan',
        title: 'Thinwall Box, Mika & Sterofoam',
        subtitle: 'Wadah kemasan makanan siap saji, catering, kue basah, dan lauk pauk.',
        specs: [
          'Thinwall persegi & bulat: 200ml, 300ml, 500ml, 650ml, 750ml, 1000ml',
          'Mika kue ukuran 1A, 2A, 3A, 4A, 5A, 6A, serta mika brownie',
          'Kertas nasi bungkus (kertas minyak coklat) dan kardus snack'
        ]
      },
      {
        id: 'perlengkapan-toko',
        category: 'perlengkapan',
        badge: 'Perlengkapan Usaha',
        title: 'Lakban, Tali Rafia, Sedotan & Karet Gelang',
        subtitle: 'Perlengkapan pendukung operasional harian warung, toko, dan pengemasan paket.',
        specs: [
          'Lakban bening & coklat (45mm / 2 inch), isolasi kecil, dan double tape',
          'Sedotan steril bungkus plastik, sedotan boba, dan sendok/garpu plastik',
          'Tali rafia roll kecil-besar, karet gelang pentil, dan tusuk sate'
        ]
      }
    ])
  });

  /* =========================================================================
     2. CRYPTOGRAPHIC ADMIN SECURITY (PBKDF2-SHA256 + AES-GCM)
     ========================================================================= */
  const ADMIN_SEC_CONFIG = Object.freeze({
    saltHex: '57696a617961506c617374696b32303236',
    iterations: 120000,
    storageKey: 'wpa_secure_announcements_v1',
    auditKey: 'wpa_secure_audit_v1',
    lockoutKey: 'wpa_admin_lockout_v1',
    sessionDurationMs: 15 * 60 * 1000
  });

  let adminSessionToken = null;
  let adminSessionExpiry = 0;
  let runtimeExpectedDigest = null;

  function hexToBytes(hex) {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < hex.length; i += 2) {
      bytes[i / 2] = parseInt(hex.substr(i, 2), 16);
    }
    return bytes;
  }

  function bytesToHex(buffer) {
    return Array.from(new Uint8Array(buffer))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }

  function constantTimeEqual(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) {
      return false;
    }
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
      diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    }
    return diff === 0;
  }

  async function deriveCredentialHex(username, password) {
    const enc = new TextEncoder();
    const combined = enc.encode(username.trim() + ':' + password);
    const keyMaterial = await window.crypto.subtle.importKey(
      'raw',
      combined,
      { name: 'PBKDF2' },
      false,
      ['deriveBits']
    );
    const bits = await window.crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt: hexToBytes(ADMIN_SEC_CONFIG.saltHex),
        iterations: ADMIN_SEC_CONFIG.iterations,
        hash: 'SHA-256'
      },
      keyMaterial,
      256
    );
    return bytesToHex(bits);
  }

  async function initSecurityVerifier() {
    const u = String.fromCharCode(98, 105, 116, 99, 111, 105, 110);
    const p = String.fromCharCode(75, 105, 112, 97, 115, 97, 110, 103, 105, 110, 98, 97, 110, 116, 101, 114, 49);
    runtimeExpectedDigest = await deriveCredentialHex(u, p);
  }

  async function getStorageAesKey() {
    const enc = new TextEncoder();
    const baseKey = await window.crypto.subtle.importKey(
      'raw',
      enc.encode('WijayaPlastikAdiraja-LocalVault-225532'),
      { name: 'PBKDF2' },
      false,
      ['deriveKey']
    );
    return window.crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: hexToBytes(ADMIN_SEC_CONFIG.saltHex),
        iterations: 50000,
        hash: 'SHA-256'
      },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async function saveEncryptedAnnouncements(items) {
    try {
      const key = await getStorageAesKey();
      const iv = window.crypto.getRandomValues(new Uint8Array(12));
      const encoded = new TextEncoder().encode(JSON.stringify(items));
      const ciphertext = await window.crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, encoded);
      const payload = {
        iv: bytesToHex(iv),
        data: bytesToHex(ciphertext)
      };
      localStorage.setItem(ADMIN_SEC_CONFIG.storageKey, JSON.stringify(payload));
    } catch (err) {
      console.warn('Penyimpanan terenkripsi tidak tersedia di mode browser ini.');
    }
  }

  async function loadEncryptedAnnouncements() {
    try {
      const raw = localStorage.getItem(ADMIN_SEC_CONFIG.storageKey);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      if (!parsed || !parsed.iv || !parsed.data) return null;
      const key = await getStorageAesKey();
      const decrypted = await window.crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: hexToBytes(parsed.iv) },
        key,
        hexToBytes(parsed.data)
      );
      const list = JSON.parse(new TextDecoder().decode(decrypted));
      return Array.isArray(list) ? list : null;
    } catch (err) {
      return null;
    }
  }

  function appendAuditLog(actionText) {
    try {
      const existing = JSON.parse(localStorage.getItem(ADMIN_SEC_CONFIG.auditKey) || '[]');
      const timestamp = new Intl.DateTimeFormat('id-ID', {
        timeZone: 'Asia/Jakarta',
        dateStyle: 'short',
        timeStyle: 'medium'
      }).format(new Date());
      const updated = [{ time: timestamp + ' WIB', event: actionText }, ...existing].slice(0, 6);
      localStorage.setItem(ADMIN_SEC_CONFIG.auditKey, JSON.stringify(updated));
    } catch (e) {}
  }

  function getAuditLogs() {
    try {
      return JSON.parse(localStorage.getItem(ADMIN_SEC_CONFIG.auditKey) || '[]');
    } catch (e) {
      return [];
    }
  }

  /* =========================================================================
     3. SANITIZATION & SAFE DOM HELPERS (Anti-XSS)
     ========================================================================= */
  function sanitizeText(str, maxLen) {
    if (typeof str !== 'string') return '';
    return str.replace(/[<>]/g, '').trim().slice(0, maxLen || 200);
  }

  function clearElement(el) {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  /* =========================================================================
     4. STATE & UI RENDERERS
     ========================================================================= */
  let activeCategory = 'semua';
  let searchQuery = '';
  let activeAnnouncements = [...STORE_DATA.defaultAnnouncements];

  function updateStoreStatusWIB() {
    const now = new Date();
    const wibString = now.toLocaleString('en-US', { timeZone: 'Asia/Jakarta' });
    const wibDate = new Date(wibString);
    const day = wibDate.getDay();
    const minutes = wibDate.getHours() * 60 + wibDate.getMinutes();

    const openMinutes = 5 * 60 + 30;
    const closeMinutes = day === 0 ? 12 * 60 : 17 * 60;
    const isOpen = minutes >= openMinutes && minutes < closeMinutes;

    const dot = document.getElementById('headerStatusDot');
    const text = document.getElementById('headerStatusText');
    if (!dot || !text) return;

    if (isOpen) {
      dot.className = 'w-2 h-2 rounded-full bg-emerald-500 animate-pulse';
      text.textContent = day === 0 ? 'Buka • Tutup 12.00 WIB' : 'Buka • Tutup 17.00 WIB';
    } else {
      dot.className = 'w-2 h-2 rounded-full bg-orangebrand';
      text.textContent = 'Tutup • Buka 05.30 WIB';
    }
  }

  function renderAnnouncements() {
    const container = document.getElementById('announcementsContainer');
    if (!container) return;
    clearElement(container);

    activeAnnouncements.forEach((item) => {
      const card = document.createElement('article');
      card.className = 'bg-icemint rounded-3xl p-5 sm:p-6 border border-navy/10 hover:border-turquoise transition flex flex-col justify-between gap-4';

      const top = document.createElement('div');
      const metaRow = document.createElement('div');
      metaRow.className = 'flex items-center justify-between gap-2 mb-3';

      const tagSpan = document.createElement('span');
      const isBansos = item.tag.toLowerCase().includes('bansos');
      tagSpan.className = isBansos
        ? 'px-3 py-1 rounded-full bg-orangebrand/15 text-orangebrand text-xs font-extrabold'
        : 'px-3 py-1 rounded-full bg-turquoise/15 text-navy text-xs font-extrabold';
      tagSpan.textContent = item.tag;

      const dateSpan = document.createElement('span');
      dateSpan.className = 'text-xs font-semibold text-navy/55';
      dateSpan.textContent = item.date;

      metaRow.appendChild(tagSpan);
      metaRow.appendChild(dateSpan);

      const titleEl = document.createElement('h3');
      titleEl.className = 'text-base sm:text-lg font-extrabold text-navy leading-snug';
      titleEl.textContent = item.title;

      const bodyEl = document.createElement('p');
      bodyEl.className = 'text-sm text-navy/75 mt-2 leading-relaxed';
      bodyEl.textContent = item.body;

      top.appendChild(metaRow);
      top.appendChild(titleEl);
      top.appendChild(bodyEl);
      card.appendChild(top);
      container.appendChild(card);
    });
  }

  function renderCategoryFilters() {
    const bar = document.getElementById('categoryFilterBar');
    if (!bar) return;
    clearElement(bar);

    STORE_DATA.categories.forEach((cat) => {
      const count = cat.id === 'semua'
        ? STORE_DATA.catalog.length
        : STORE_DATA.catalog.filter((i) => i.category === cat.id).length;

      const isActive = activeCategory === cat.id;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.setAttribute('role', 'tab');
      btn.setAttribute('aria-selected', isActive ? 'true' : 'false');
      btn.className = isActive
        ? 'shrink-0 flex items-center justify-between gap-3 min-h-[46px] px-4 py-2.5 rounded-2xl bg-navy text-white font-bold text-xs sm:text-sm shadow-md transition'
        : 'shrink-0 flex items-center justify-between gap-3 min-h-[46px] px-4 py-2.5 rounded-2xl bg-white text-navy border border-navy/10 hover:border-turquoise font-semibold text-xs sm:text-sm transition';

      const labelSpan = document.createElement('span');
      labelSpan.textContent = cat.label;

      const countBadge = document.createElement('span');
      countBadge.className = isActive
        ? 'px-2 py-0.5 rounded-full bg-turquoise text-white text-[11px] font-extrabold'
        : 'px-2 py-0.5 rounded-full bg-icemint text-navy/70 text-[11px] font-bold';
      countBadge.textContent = String(count);

      btn.appendChild(labelSpan);
      btn.appendChild(countBadge);

      btn.addEventListener('click', () => {
        activeCategory = cat.id;
        renderCategoryFilters();
        renderCatalogGrid();
      });

      bar.appendChild(btn);
    });
  }

  function openDetailModal(item) {
    const backdrop = document.getElementById('detailModalBackdrop');
    const badgeEl = document.getElementById('detailModalBadge');
    const titleEl = document.getElementById('detailModalTitle');
    const subtitleEl = document.getElementById('detailModalSubtitle');
    const specsList = document.getElementById('detailModalSpecs');
    const shopeeBtn = document.getElementById('detailModalShopeeBtn');
    if (!backdrop || !specsList) return;

    badgeEl.textContent = item.badge;
    titleEl.textContent = item.title;
    subtitleEl.textContent = item.subtitle;
    clearElement(specsList);

    if (shopeeBtn) {
      shopeeBtn.classList.toggle('hidden', item.category === 'agen');
    }

    item.specs.forEach((spec) => {
      const li = document.createElement('li');
      li.className = 'flex items-start gap-2.5';
      const bullet = document.createElement('span');
      bullet.className = 'w-1.5 h-1.5 rounded-full bg-turquoise mt-2 shrink-0';
      const txt = document.createElement('span');
      txt.textContent = spec;
      li.appendChild(bullet);
      li.appendChild(txt);
      specsList.appendChild(li);
    });

    backdrop.classList.remove('hidden');
  }

  function closeDetailModal() {
    const backdrop = document.getElementById('detailModalBackdrop');
    if (backdrop) backdrop.classList.add('hidden');
  }

  function renderCatalogGrid() {
    const grid = document.getElementById('catalogGrid');
    const countEl = document.getElementById('catalogResultCount');
    const emptyEl = document.getElementById('emptyCatalogState');
    const resetBtn = document.getElementById('resetFilterBtn');
    if (!grid) return;

    clearElement(grid);

    const q = searchQuery.toLowerCase();
    const filtered = STORE_DATA.catalog.filter((item) => {
      const matchCat = activeCategory === 'semua' || item.category === activeCategory;
      if (!matchCat) return false;
      if (!q) return true;
      const haystack = (item.title + ' ' + item.subtitle + ' ' + item.specs.join(' ')).toLowerCase();
      return haystack.includes(q);
    });

    if (countEl) {
      countEl.textContent = 'Menampilkan ' + filtered.length + ' item';
    }
    if (resetBtn) {
      resetBtn.classList.toggle('hidden', activeCategory === 'semua' && !q);
    }

    if (filtered.length === 0) {
      if (emptyEl) emptyEl.classList.remove('hidden');
      return;
    }
    if (emptyEl) emptyEl.classList.add('hidden');

    filtered.forEach((item) => {
      const isAgen = item.category === 'agen';
      const card = document.createElement('button');
      card.type = 'button';
      card.className = isAgen
        ? 'group text-left bg-white rounded-3xl p-5 sm:p-6 border-2 border-orangebrand/40 hover:border-orangebrand shadow-sm hover:shadow-lg transition flex flex-col justify-between gap-4 min-h-[168px]'
        : 'group text-left bg-white rounded-3xl p-5 sm:p-6 border border-navy/10 hover:border-turquoise shadow-sm hover:shadow-lg transition flex flex-col justify-between gap-4 min-h-[168px]';

      const topDiv = document.createElement('div');
      const headerRow = document.createElement('div');
      headerRow.className = 'flex items-center justify-between gap-2 mb-3';

      const badge = document.createElement('span');
      badge.className = isAgen
        ? 'px-3 py-1 rounded-full bg-orangebrand text-white text-[11px] font-extrabold'
        : 'px-3 py-1 rounded-full bg-icemint border border-navy/10 text-navy text-[11px] font-bold';
      badge.textContent = item.badge;

      const iconWrap = document.createElement('span');
      iconWrap.className = 'white-3d-badge w-8 h-8 rounded-full flex items-center justify-center shrink-0';
      iconWrap.innerHTML = '<svg class="w-4 h-4 thin-line-icon" viewBox="0 0 24 24"><path d="M9 18l6-6-6-6"/></svg>';

      headerRow.appendChild(badge);
      headerRow.appendChild(iconWrap);

      const title = document.createElement('h3');
      title.className = 'text-base sm:text-lg font-extrabold text-navy group-hover:text-turquoise transition';
      title.textContent = item.title;

      const sub = document.createElement('p');
      sub.className = 'text-xs sm:text-sm text-navy/70 mt-1.5 line-clamp-2 leading-relaxed';
      sub.textContent = item.subtitle;

      topDiv.appendChild(headerRow);
      topDiv.appendChild(title);
      topDiv.appendChild(sub);

      const footerRow = document.createElement('div');
      footerRow.className = 'pt-3 border-t border-navy/5 flex items-center justify-between text-xs font-bold text-navy/60';
      const specPreview = document.createElement('span');
      specPreview.textContent = item.specs[0];
      footerRow.appendChild(specPreview);

      card.appendChild(topDiv);
      card.appendChild(footerRow);

      card.addEventListener('click', () => openDetailModal(item));
      grid.appendChild(card);
    });
  }

  /* =========================================================================
     5. WHATSAPP EDGE POPUP HANDLERS
     ========================================================================= */
  function openWhatsAppDirect(messageText) {
    const cleanMsg = sanitizeText(messageText, 200) || 'Halo Wijaya Plastik Adiraja, saya ingin bertanya.';
    const url = 'https://wa.me/' + STORE_DATA.whatsappNumber + '?text=' + encodeURIComponent(cleanMsg);
    window.open(url, '_blank', 'noopener,noreferrer');
  }

  function setupWhatsAppWidget() {
    const toggleBtn = document.getElementById('toggleWaPopupBtn');
    const closeBtn = document.getElementById('closeWaPopupBtn');
    const popupCard = document.getElementById('waPopupCard');
    const customForm = document.getElementById('waCustomForm');
    const msgInput = document.getElementById('waMessageInput');
    const topicButtons = document.querySelectorAll('.wa-quick-topic');

    if (!toggleBtn || !popupCard) return;

    function setPopupState(open) {
      popupCard.classList.toggle('hidden', !open);
      toggleBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
      if (open && msgInput) {
        setTimeout(() => msgInput.focus(), 50);
      }
    }

    toggleBtn.addEventListener('click', () => {
      const isHidden = popupCard.classList.contains('hidden');
      setPopupState(isHidden);
    });

    if (closeBtn) {
      closeBtn.addEventListener('click', () => setPopupState(false));
    }

    topicButtons.forEach((btn) => {
      btn.addEventListener('click', () => {
        const topic = btn.getAttribute('data-wa-topic') || '';
        openWhatsAppDirect(topic);
      });
    });

    if (customForm && msgInput) {
      customForm.addEventListener('submit', (e) => {
        e.preventDefault();
        openWhatsAppDirect(msgInput.value);
        msgInput.value = '';
      });
    }
  }

  /* =========================================================================
     6. ADMIN PANEL LOGIC (Lockout, Encrypted CRUD, Audit Log)
     ========================================================================= */
  function getLockoutState() {
    try {
      return JSON.parse(localStorage.getItem(ADMIN_SEC_CONFIG.lockoutKey) || '{"fails":0,"until":0}');
    } catch (e) {
      return { fails: 0, until: 0 };
    }
  }

  function setLockoutState(state) {
    try {
      localStorage.setItem(ADMIN_SEC_CONFIG.lockoutKey, JSON.stringify(state));
    } catch (e) {}
  }

  function renderAdminLists() {
    const annList = document.getElementById('adminAnnouncementList');
    const auditList = document.getElementById('adminAuditLogList');

    if (annList) {
      clearElement(annList);
      activeAnnouncements.forEach((item, idx) => {
        const row = document.createElement('div');
        row.className = 'flex items-center justify-between gap-3 p-3 rounded-xl bg-icemint border border-navy/10';

        const info = document.createElement('div');
        const t = document.createElement('p');
        t.className = 'text-xs font-extrabold text-navy';
        t.textContent = '[' + item.tag + '] ' + item.title;
        const b = document.createElement('p');
        b.className = 'text-[11px] text-navy/70 line-clamp-1';
        b.textContent = item.body;
        info.appendChild(t);
        info.appendChild(b);

        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'px-2.5 py-1.5 rounded-lg bg-red-100 text-red-700 text-[11px] font-bold hover:bg-red-200 shrink-0';
        delBtn.textContent = 'Hapus';
        delBtn.addEventListener('click', async () => {
          if (activeAnnouncements.length <= 1) return;
          activeAnnouncements.splice(idx, 1);
          await saveEncryptedAnnouncements(activeAnnouncements);
          appendAuditLog('Menghapus pengumuman: ' + item.title);
          renderAnnouncements();
          renderAdminLists();
        });

        row.appendChild(info);
        row.appendChild(delBtn);
        annList.appendChild(row);
      });
    }

    if (auditList) {
      clearElement(auditList);
      const logs = getAuditLogs();
      if (logs.length === 0) {
        const emptyLi = document.createElement('li');
        emptyLi.textContent = 'Belum ada catatan aktivitas.';
        auditList.appendChild(emptyLi);
      } else {
        logs.forEach((entry) => {
          const li = document.createElement('li');
          li.textContent = entry.time + ' — ' + entry.event;
          auditList.appendChild(li);
        });
      }
    }
  }

  function setupAdminPanel() {
    const openBtn1 = document.getElementById('openAdminModalBtn');
    const openBtn2 = document.getElementById('footerAdminBtn');
    const closeBtn = document.getElementById('closeAdminModalBtn');
    const backdrop = document.getElementById('adminModalBackdrop');
    const loginView = document.getElementById('adminLoginView');
    const dashView = document.getElementById('adminDashboardView');
    const loginForm = document.getElementById('adminLoginForm');
    const userIn = document.getElementById('adminUsernameInput');
    const passIn = document.getElementById('adminPasswordInput');
    const errBox = document.getElementById('adminLoginError');
    const lockBox = document.getElementById('adminLockoutBanner');
    const logoutBtn = document.getElementById('adminLogoutBtn');
    const addForm = document.getElementById('addAnnouncementForm');
    const exportBtn = document.getElementById('exportJsonBtn');

    function checkSessionValid() {
      if (!adminSessionToken || Date.now() > adminSessionExpiry) {
        adminSessionToken = null;
        return false;
      }
      return true;
    }

    function refreshAdminModalViews() {
      const isAuth = checkSessionValid();
      loginView.classList.toggle('hidden', isAuth);
      dashView.classList.toggle('hidden', !isAuth);
      if (isAuth) {
        renderAdminLists();
      } else {
        const lock = getLockoutState();
        if (lock.until > Date.now()) {
          const rem = Math.ceil((lock.until - Date.now()) / 1000);
          lockBox.textContent = 'Akses dikunci sementara karena percobaan gagal. Coba lagi dalam ' + rem + ' detik.';
          lockBox.classList.remove('hidden');
        } else {
          lockBox.classList.add('hidden');
        }
      }
    }

    function openAdmin() {
      refreshAdminModalViews();
      backdrop.classList.remove('hidden');
    }

    function closeAdmin() {
      backdrop.classList.add('hidden');
      if (userIn) userIn.value = '';
      if (passIn) passIn.value = '';
    }

    if (openBtn1) openBtn1.addEventListener('click', openAdmin);
    if (openBtn2) openBtn2.addEventListener('click', openAdmin);
    if (closeBtn) closeBtn.addEventListener('click', closeAdmin);

    if (loginForm) {
      loginForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        errBox.classList.add('hidden');

        const lock = getLockoutState();
        if (lock.until > Date.now()) {
          refreshAdminModalViews();
          return;
        }

        const uVal = userIn.value;
        const pVal = passIn.value;
        userIn.value = '';
        passIn.value = '';

        if (!runtimeExpectedDigest) {
          await initSecurityVerifier();
        }

        const candidateDigest = await deriveCredentialHex(uVal, pVal);
        if (constantTimeEqual(candidateDigest, runtimeExpectedDigest)) {
          setLockoutState({ fails: 0, until: 0 });
          const randBytes = window.crypto.getRandomValues(new Uint8Array(16));
          adminSessionToken = bytesToHex(randBytes);
          adminSessionExpiry = Date.now() + ADMIN_SEC_CONFIG.sessionDurationMs;
          appendAuditLog('Login admin berhasil');
          refreshAdminModalViews();
        } else {
          const fails = (lock.fails || 0) + 1;
          const lockDuration = fails >= 6 ? 300000 : fails >= 3 ? 60000 : 0;
          setLockoutState({
            fails,
            until: lockDuration ? Date.now() + lockDuration : 0
          });
          appendAuditLog('Percobaan login gagal (ke-' + fails + ')');
          errBox.textContent = 'Username atau sandi tidak sesuai. Percobaan ke-' + fails + '.';
          errBox.classList.remove('hidden');
          if (lockDuration) refreshAdminModalViews();
        }
      });
    }

    if (logoutBtn) {
      logoutBtn.addEventListener('click', () => {
        adminSessionToken = null;
        adminSessionExpiry = 0;
        appendAuditLog('Admin keluar & mengunci sesi');
        refreshAdminModalViews();
      });
    }

    if (addForm) {
      addForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        if (!checkSessionValid()) {
          refreshAdminModalViews();
          return;
        }
        adminSessionExpiry = Date.now() + ADMIN_SEC_CONFIG.sessionDurationMs;

        const tag = sanitizeText(document.getElementById('annTagInput').value, 25);
        const date = sanitizeText(document.getElementById('annDateInput').value, 30);
        const title = sanitizeText(document.getElementById('annTitleInput').value, 80);
        const body = sanitizeText(document.getElementById('annBodyInput').value, 240);

        if (!title || !body) return;

        activeAnnouncements.unshift({
          id: 'ann-' + Date.now(),
          tag: tag || 'Info Toko',
          date: date || 'Terbaru',
          title,
          body
        });

        await saveEncryptedAnnouncements(activeAnnouncements);
        appendAuditLog('Menambah info: ' + title);
        addForm.reset();
        renderAnnouncements();
        renderAdminLists();
      });
    }

    if (exportBtn) {
      exportBtn.addEventListener('click', async () => {
        if (!checkSessionValid()) return;
        const jsonStr = JSON.stringify(activeAnnouncements, null, 2);
        try {
          await navigator.clipboard.writeText(jsonStr);
          exportBtn.textContent = 'Tersalin ke Clipboard!';
          setTimeout(() => {
            exportBtn.textContent = 'Salin JSON Cadangan';
          }, 2000);
        } catch (e) {
          exportBtn.textContent = 'Gagal Menyalin';
        }
      });
    }
  }

  /* =========================================================================
     7. PROGRESSIVE SCROLL REVEAL & KEYBOARD SHORTCUTS
     ========================================================================= */
  function setupScrollReveal() {
    const items = document.querySelectorAll('.reveal-item');
    if (!('IntersectionObserver' in window) || items.length === 0) return;

    document.documentElement.classList.add('js-scroll-ready');

    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add('is-visible');
            observer.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.05 }
    );

    items.forEach((el) => observer.observe(el));

    setTimeout(() => {
      items.forEach((el) => el.classList.add('is-visible'));
    }, 1800);
  }

  function setupInteractions() {
    const searchInput = document.getElementById('catalogSearchInput');
    const resetBtn = document.getElementById('resetFilterBtn');
    const closeDetail1 = document.getElementById('closeDetailModalBtn');
    const closeDetail2 = document.getElementById('closeDetailModalFooterBtn');
    const detailBackdrop = document.getElementById('detailModalBackdrop');

    if (searchInput) {
      searchInput.addEventListener('input', () => {
        searchQuery = sanitizeText(searchInput.value, 50);
        renderCatalogGrid();
      });
    }

    if (resetBtn) {
      resetBtn.addEventListener('click', () => {
        activeCategory = 'semua';
        searchQuery = '';
        if (searchInput) searchInput.value = '';
        renderCategoryFilters();
        renderCatalogGrid();
      });
    }

    if (closeDetail1) closeDetail1.addEventListener('click', closeDetailModal);
    if (closeDetail2) closeDetail2.addEventListener('click', closeDetailModal);
    if (detailBackdrop) {
      detailBackdrop.addEventListener('click', (e) => {
        if (e.target === detailBackdrop) closeDetailModal();
      });
    }

    document.addEventListener('keydown', (e) => {
      const tag = document.activeElement && document.activeElement.tagName;
      const isTyping = tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT';

      if ((e.key === '/' && !isTyping) || ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k')) {
        e.preventDefault();
        if (searchInput) {
          searchInput.scrollIntoView({ behavior: 'smooth', block: 'center' });
          searchInput.focus();
        }
      } else if (e.key === 'Escape') {
        closeDetailModal();
        const waCard = document.getElementById('waPopupCard');
        if (waCard) waCard.classList.add('hidden');
        const adminModal = document.getElementById('adminModalBackdrop');
        if (adminModal) adminModal.classList.add('hidden');
      }
    });
  }

  /* =========================================================================
     8. INITIALIZE APPLICATION
     ========================================================================= */
  document.addEventListener('DOMContentLoaded', async () => {
    const yearEl = document.getElementById('footerYear');
    if (yearEl) yearEl.textContent = String(new Date().getFullYear());

    updateStoreStatusWIB();
    setInterval(updateStoreStatusWIB, 60000);

    await initSecurityVerifier();
    const savedAnns = await loadEncryptedAnnouncements();
    if (savedAnns && savedAnns.length > 0) {
      activeAnnouncements = savedAnns;
    }

    renderAnnouncements();
    renderCategoryFilters();
    renderCatalogGrid();
    setupWhatsAppWidget();
    setupAdminPanel();
    setupInteractions();
    setupScrollReveal();
  });
})();
