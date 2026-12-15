/**
 * ============================================================================
 * UBUK.ONE / UBUK.PAY — NOYAU ALGORITHMIQUE SOUVERAIN UNIFIÉ (ubuk-algorithms.js)
 * Édition Consolidée V6.6 • Charte v2.1 • 0,00 % Ribā (AAOIFI / OHADA / SYSCOHADA)
 * Opérateur : FEFEO GROUP SARL (Douala 2, Cameroun • RCCM RC/DLA/2022/B/3075)
 * Domiciliation Bancaire : Advans Cameroun • Compte 00100166741
 * ============================================================================
 */
(function (global) {
  "use strict";

  const UBUK_CONFIG = Object.freeze({
    VERSION: "V6.6-2026",
    BANK_NAME: "Advans Cameroun",
    BANK_ACCOUNT: "00100166741",
    BANK_RIB: "CI154 00101 00100166741 00",
    USSD_MAIN: "*150*7711#",
    USSD_VERIFY: "*150*7711*9#",
    PLAFOND_FLOAT_SHIELD: 2500000, // 2 500 000 FCFA
    SEUIL_ALERTE_FLOAT_PCT: 80,    // 2 000 000 FCFA
    GOLD_24K_XAF_PER_GRAM: 52450,  // Cours de référence Or 24K (UBUK.MIZAN)
    FX_RATES_TO_XAF: {
      XAF: 1,
      XOF: 1,
      EUR: 655.957,
      USD: 605.0,
      GBP: 768.0,
      CAD: 440.0,
      CHF: 685.0,
      AED: 164.7,
      SAR: 161.3,
      NGN: 0.40,
      KES: 4.68,
      GHS: 41.5,
      MAD: 60.5
    }
  });

  // --------------------------------------------------------------------------
  // 1. SÉCURITÉ DOM & CRYPTOGRAPHIE SHA-256 (ANTI-XSS & SCELLAGE)
  // --------------------------------------------------------------------------
  function escapeHtml(str) {
    return String(str == null ? "" : str).replace(/[&<>"']/g, function (m) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[m];
    });
  }

  async function sha256Hex(payload) {
    const text = typeof payload === "string" ? payload : JSON.stringify(payload);
    if (global.crypto && global.crypto.subtle && global.TextEncoder) {
      const buf = await global.crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
      return Array.from(new Uint8Array(buf))
        .map(function (b) { return b.toString(16).padStart(2, "0"); })
        .join("")
        .toUpperCase();
    }
    return "SHA256-OFFLINE-" + Date.now().toString(16).toUpperCase();
  }

  // --------------------------------------------------------------------------
  // 2. IDENTIFIANT SOUVERAIN UNIVERSEL (ID-UBUK v3.0 • 18 RÔLES • LUHN MOD 10)
  // --------------------------------------------------------------------------
  const UBUK_ID_ENGINE = {
    ROLES_VALIDES: [
      "U", "F", "I", "S", "T", // Famille 1 : Individus & Foyers
      "G",                     // Famille 2 : Alvéoles Communautaires ACES
      "A", "K",                // Famille 3 : Agents CICO & Kiosques Solaires
      "B", "Z",                // Famille 4 : Brigades 5 Abeilles & Collecteurs Zakāh
      "M", "V", "E",           // Famille 5 : Marchands, Mobilité Buraq & Entités ERP
      "P", "X",                // Famille 6 : Telcos & Comptoirs Change / Banques
      "D", "Q", "S0"           // Famille 7 : IoT Solaire, Auditeurs 4 Yeux & Sentinelle IA
    ],
    SCEAUX_VALIDES: ["L", "A", "D"],

    calculerCleLuhn: function (chiffres) {
      const clean = String(chiffres).replace(/\D/g, "");
      let somme = 0;
      let doubler = false;
      for (let i = clean.length - 1; i >= 0; i--) {
        let n = parseInt(clean[i], 10);
        if (doubler) {
          n *= 2;
          if (n > 9) n -= 9;
        }
        somme += n;
        doubler = !doubler;
      }
      return (10 - (somme % 10)) % 10;
    },

    generer: function (opts) {
      const cfg = opts || {};
      const r = String(cfg.role || "U").toUpperCase();
      const s = String(cfg.sceau || "L").toUpperCase();
      const p = String(cfg.pays || "237").replace(/\D/g, "");
      const t = String(cfg.telephone || "").replace(/\D/g, "");
      const h = String(cfg.hash4 || "8F3A").toUpperCase().replace(/[^0-9A-F]/g, "").padEnd(4, "0").slice(0, 4);

      if (!this.ROLES_VALIDES.includes(r)) throw new Error("Code rôle ID-UBUK invalide : " + r);
      if (!this.SCEAUX_VALIDES.includes(s)) throw new Error("Sceau biométrique invalide : " + s);
      if (t.length < 6) throw new Error("Numéro téléphone MSISDN trop court");

      const cle = this.calculerCleLuhn(p + t);
      return "UBK-" + r + "-" + p + "-" + t + "-" + s + h + "-" + cle;
    },

    verifier: function (idComplet) {
      const m = /^UBK-([A-Z0-9]{1,2})-(\d{1,3})-(\d{6,12})-([LAD])([0-9A-F]{4})-(\d)$/.exec(
        String(idComplet || "").trim()
      );
      if (!m) return { valide: false, motif: "Format syntaxique non conforme ID-UBUK v3.0" };
      if (!this.ROLES_VALIDES.includes(m[1])) return { valide: false, motif: "Préfixe rôle non reconnu : " + m[1] };

      const cleAttendue = this.calculerCleLuhn(m[2] + m[3]);
      if (parseInt(m[6], 10) !== cleAttendue) {
        return { valide: false, motif: "Erreur de saisie détectée (Clé Luhn invalide)" };
      }
      return {
        valide: true,
        role: m[1],
        pays: m[2],
        telephone: m[3],
        sceau: m[4],
        hash: m[5],
        cle: cleAttendue
      };
    }
  };

  // --------------------------------------------------------------------------
  // 3. CANTONNEMENT ÉTANCHE DES 13+1 COMPTES (selectCanton13)
  // --------------------------------------------------------------------------
  const CANTONS_13 = Object.freeze({
    C01: "01. C7-WALLET (Portefeuilles Clients • SYSCOHADA 521101)",
    C02: "02. C5-GROUPES (Alvéoles ACES • SYSCOHADA 471100)",
    C03: "03. C1-TABARRU (Fonds Mutuel TAKAFUL 80 %)",
    C04: "04. C3-ZAKAT-ASNAF (87,5 % Ayants Droit Sourate 9:60)",
    "04-B": "04-B. C3-MICRO-DONS-ARRONDIS (SYSCOHADA 471104 • 0 % Frais)",
    C05: "05. C3-ZAKAT-AMILUN (12,5 % Max Collecteurs Zakāh)",
    C06: "06. C4-WAQF (Cash-Waqf Perpétuel • Capital Intouchable)",
    C07: "07. C6-TALENTS (Fonds Rotatif Qarḍ Ḥasan 0,00 % Ribā)",
    C08: "08. C2-WAKALA-FALAH (Exploitation & Gestion 20 %)",
    C09: "09. C8-INFRA (Matériel Aratek 8R Plus & Stations Solaires • 521109)",
    C10: "10. C8-MEDIAS (Production & Contenus)",
    C11: "11. C8-KALAM (Académie Classroom Kalam & SaaS ERP • 706000)",
    C12: "12. C8-BURAQ-ESCROW (Séquestre Commercial & Mobilité • 401000)",
    C13: "13. C8-MIZAN-FX (Change Comptant Bay' aṣ-Ṣarf & Or 24K • 521000)"
  });

  function selectCanton13(opCode) {
    const map = {
      "OP-01": "C01", "OP-02": "C01", "OP-03": "C01", "OP-04": "C08",
      "OP-05": "C07", "OP-06": "C03", "OP-07": "C12", "OP-08": "C01",
      "OP-09": "C04", "OP-10": "C11", "OP-11": "C02", "OP-12": "C02",
      "OP-13": "04-B", "OP-14": "C02", "OP-15": "C06", "OP-16": "C07",
      "OP-17": "C12", "OP-18": "C02", "OP-19": "C04", "OP-20": "04-B",
      "OP-21": "C09", "OP-22": "C11", "OP-23": "C03", "OP-24": "C11",
      "OP-25": "C13", "OP-26": "C09", "OP-27": "C13", "OP-28": "C09",
      "OP-29": "C03", "OP-30": "C09", "OP-31": "C09", "OP-32": "C09",
      "OP-33": "C11", "OP-34": "04-B", "OP-35": "C01", "OP-36": "C13"
    };
    const code = map[String(opCode || "").toUpperCase()] || "C01";
    return { code: code, libelle: CANTONS_13[code] };
  }

  // --------------------------------------------------------------------------
  // 4. TARIFICATION VERROUILLÉE V6.6 & ISOLATION FISCALE (TTA + RAS -> 442000)
  // --------------------------------------------------------------------------
  function computeFeesV66(opCode, amountInput, opts) {
    const options = opts || {};
    const hasNiu = options.hasNiu !== false;
    const isAtm = options.isAtm === true;
    const hasKioskInvestor = options.hasKioskInvestor !== false;
    const amount = Math.max(0, Math.trunc(Number(amountInput) || 0));
    const op = String(opCode || "").toUpperCase();

    // Cas 1 : Scolarité Fractionnée OP-01 (1 250 F = 1 000 F École + 250 F Service dont 15 F max Agent)
    if (op === "OP-01") {
      const ras = hasNiu ? 0.82 : 1.50;
      const agentNet = Number((15 - ras).toFixed(2));
      return {
        op: op, principal: 1000, clientFee: 250, totalDebited: 1250,
        tta: 0, ras: ras, agentGross: 15, agentNet: agentNet,
        investorPart: 0, platformNet: Number((250 - 15).toFixed(2)),
        cantonPrimary: CANTONS_13.C01, cantonFee: CANTONS_13.C08
      };
    }

    // Cas 2 : Opérations Exonérées (0 FCFA Frais Client)
    if (["OP-02", "OP-03", "OP-09", "OP-11", "OP-15", "OP-31"].includes(op) || (op === "OP-08" && amount <= 5000)) {
      return {
        op: op, principal: amount, clientFee: 0, totalDebited: amount,
        tta: 0, ras: 0, agentGross: 0, agentNet: 0,
        investorPart: 0, platformNet: 0,
        cantonPrimary: selectCanton13(op).libelle, cantonFee: null
      };
    }

    // Cas 3 : Barème 5 Tranches (T1 à T5)
    let baseCommission = 50; // T1 : 100 - 4 999 F
    if (isAtm && op === "OP-04") {
      baseCommission = 250; // Tarif fixe ATM
    } else if (amount >= 250000) {
      baseCommission = 2500; // T5 Plafond absolu 2 500 FCFA
    } else if (amount >= 100000) {
      baseCommission = Math.round(amount * 0.01); // T4 : 1,00 %
    } else if (amount >= 25000) {
      baseCommission = Math.round(amount * 0.012); // T3 : 1,20 %
    } else if (amount >= 5000) {
      baseCommission = Math.round(amount * 0.015); // T2 : 1,50 %
    }

    // Taxe sur les Transferts d'Argent (TTA : 0,2 % + 4 F -> Compte 442000)
    const tta = Math.round(amount * 0.002) + 4;
    const rasRate = hasNiu ? 0.055 : 0.10;

    // Part Agent (30 % brut, plafonné à 15 F sur T1)
    const agentGross = baseCommission === 50 ? 15 : Number((baseCommission * 0.30).toFixed(2));
    const agentRas = Number((agentGross * rasRate).toFixed(2));
    const agentNet = Number((agentGross - agentRas).toFixed(2));

    // Part Investisseur Kiosque Participatif (25 % brut)
    const investorGross = hasKioskInvestor ? Number((baseCommission * 0.25).toFixed(2)) : 0;
    const investorRas = Number((investorGross * rasRate).toFixed(2));
    const investorNet = Number((investorGross - investorRas).toFixed(2));
/**
 * ============================================================================
 * UBUK.ONE / UBUK.PAY — NOYAU ALGORITHMIQUE SOUVERAIN UNIFIÉ (ubuk-algorithms.js)
 * Édition Consolidée V6.6 • Charte v2.1 • 0,00 % Ribā (AAOIFI / OHADA / SYSCOHADA)
 * Opérateur : FEFEO GROUP SARL (Douala 2, Cameroun • RCCM RC/DLA/2022/B/3075)
 * Domiciliation Bancaire : Advans Cameroun • Compte 00100166741
 * ============================================================================
 */
(function (global) {
  "use strict";

  const UBUK_CONFIG = Object.freeze({
    VERSION: "V6.6-2026",
    BANK_NAME: "Advans Cameroun",
    BANK_ACCOUNT: "00100166741",
    BANK_RIB: "CI154 00101 00100166741 00",
    USSD_MAIN: "*150*7711#",
    USSD_VERIFY: "*150*7711*9#",
    PLAFOND_FLOAT_SHIELD: 2500000,
    SEUIL_ALERTE_FLOAT_PCT: 80,
    GOLD_24K_XAF_PER_GRAM: 52450,
    FX_RATES_TO_XAF: {
      XAF: 1,
      XOF: 1,
      EUR: 655.957,
      USD: 605.0,
      GBP: 768.0,
      CAD: 440.0,
      CHF: 685.0,
      AED: 164.7,
      SAR: 161.3,
      NGN: 0.40,
      KES: 4.68,
      GHS: 41.5,
      MAD: 60.5
    }
  });

  // 1. SÉCURITÉ DOM & CRYPTOGRAPHIE SHA-256
  function escapeHtml(str) {
    return String(str == null ? "" : str).replace(/[&<>"']/g, function (m) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[m];
    });
  }

  async function sha256Hex(payload) {
    const text = typeof payload === "string" ? payload : JSON.stringify(payload);
    if (global.crypto && global.crypto.subtle && global.TextEncoder) {
      const buf = await global.crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
      return Array.from(new Uint8Array(buf))
        .map(function (b) { return b.toString(16).padStart(2, "0"); })
        .join("")
        .toUpperCase();
    }
    return "SHA256-OFFLINE-" + Date.now().toString(16).toUpperCase();
  }

  // 2. IDENTIFIANT SOUVERAIN UNIVERSEL (ID-UBUK v3.0 • 18 RÔLES • LUHN MOD 10)
  const UBUK_ID_ENGINE = {
    ROLES_VALIDES: [
      "U", "F", "I", "S", "T",
      "G",
      "A", "K",
      "B", "Z",
      "M", "V", "E",
      "P", "X",
      "D", "Q", "S0"
    ],
    SCEAUX_VALIDES: ["L", "A", "D"],

    calculerCleLuhn: function (chiffres) {
      const clean = String(chiffres).replace(/\D/g, "");
      let somme = 0;
      let doubler = false;
      for (let i = clean.length - 1; i >= 0; i--) {
        let n = parseInt(clean[i], 10);
        if (doubler) {
          n *= 2;
          if (n > 9) n -= 9;
        }
        somme += n;
        doubler = !doubler;
      }
      return (10 - (somme % 10)) % 10;
    },

    generer: function (opts) {
      const cfg = opts || {};
      const r = String(cfg.role || "U").toUpperCase();
      const s = String(cfg.sceau || "L").toUpperCase();
      const p = String(cfg.pays || "237").replace(/\D/g, "");
      const t = String(cfg.telephone || "").replace(/\D/g, "");
      const h = String(cfg.hash4 || "8F3A").toUpperCase().replace(/[^0-9A-F]/g, "").padEnd(4, "0").slice(0, 4);

      if (!this.ROLES_VALIDES.includes(r)) throw new Error("Code rôle ID-UBUK invalide : " + r);
      if (!this.SCEAUX_VALIDES.includes(s)) throw new Error("Sceau biométrique invalide : " + s);
      if (t.length < 6) throw new Error("Numéro téléphone MSISDN trop court");

      const cle = this.calculerCleLuhn(p + t);
      return "UBK-" + r + "-" + p + "-" + t + "-" + s + h + "-" + cle;
    },

    verifier: function (idComplet) {
      const m = /^UBK-([A-Z0-9]{1,2})-(\d{1,3})-(\d{6,12})-([LAD])([0-9A-F]{4})-(\d)$/.exec(
        String(idComplet || "").trim()
      );
      if (!m) return { valide: false, motif: "Format syntaxique non conforme ID-UBUK v3.0" };
      if (!this.ROLES_VALIDES.includes(m[1])) return { valide: false, motif: "Préfixe rôle non reconnu : " + m[1] };

      const cleAttendue = this.calculerCleLuhn(m[2] + m[3]);
      if (parseInt(m[6], 10) !== cleAttendue) {
        return { valide: false, motif: "Erreur de saisie détectée (Clé Luhn invalide)" };
      }
      return {
        valide: true,
        role: m[1],
        pays: m[2],
        telephone: m[3],
        sceau: m[4],
        hash: m[5],
        cle: cleAttendue
      };
    }
  };

  // 3. CANTONNEMENT ÉTANCHE DES 13+1 COMPTES (selectCanton13)
  const CANTONS_13 = Object.freeze({
    C01: "01. C7-WALLET (Portefeuilles Clients • SYSCOHADA 521101)",
    C02: "02. C5-GROUPES (Alvéoles ACES • SYSCOHADA 471100)",
    C03: "03. C1-TABARRU (Fonds Mutuel TAKAFUL 80 %)",
    C04: "04. C3-ZAKAT-ASNAF (87,5 % Ayants Droit Sourate 9:60)",
    "04-B": "04-B. C3-MICRO-DONS-ARRONDIS (SYSCOHADA 471104 • 0 % Frais)",
    C05: "05. C3-ZAKAT-AMILUN (12,5 % Max Collecteurs Zakāh)",
    C06: "06. C4-WAQF (Cash-Waqf Perpétuel • Capital Intouchable)",
    C07: "07. C6-TALENTS (Fonds Rotatif Qarḍ Ḥasan 0,00 % Ribā)",
    C08: "08. C2-WAKALA-FALAH (Exploitation & Gestion 20 %)",
    C09: "09. C8-INFRA (Matériel Aratek 8R Plus & Stations Solaires • 521109)",
    C10: "10. C8-MEDIAS (Production & Contenus)",
    C11: "11. C8-KALAM (Académie Classroom Kalam & SaaS ERP • 706000)",
    C12: "12. C8-BURAQ-ESCROW (Séquestre Commercial & Mobilité • 401000)",
    C13: "13. C8-MIZAN-FX (Change Comptant Bay' aṣ-Ṣarf & Or 24K • 521000)"
  });

  function selectCanton13(opCode) {
    const map = {
      "OP-01": "C01", "OP-02": "C01", "OP-03": "C01", "OP-04": "C08",
      "OP-05": "C07", "OP-06": "C03", "OP-07": "C12", "OP-08": "C01",
      "OP-09": "C04", "OP-10": "C11", "OP-11": "C02", "OP-12": "C02",
      "OP-13": "04-B", "OP-14": "C02", "OP-15": "C06", "OP-16": "C07",
      "OP-17": "C12", "OP-18": "C02", "OP-19": "C04", "OP-20": "04-B",
      "OP-21": "C09", "OP-22": "C11", "OP-23": "C03", "OP-24": "C11",
      "OP-25": "C13", "OP-26": "C09", "OP-27": "C13", "OP-28": "C09",
      "OP-29": "C03", "OP-30": "C09", "OP-31": "C09", "OP-32": "C09",
      "OP-33": "C11", "OP-34": "04-B", "OP-35": "C01", "OP-36": "C13"
    };
    const code = map[String(opCode || "").toUpperCase()] || "C01";
    return { code: code, libelle: CANTONS_13[code] };
  }

  // 4. TARIFICATION VERROUILLÉE V6.6 & ISOLATION FISCALE (TTA + RAS -> 442000)
  function computeFeesV66(opCode, amountInput, opts) {
    const options = opts || {};
    const hasNiu = options.hasNiu !== false;
    const isAtm = options.isAtm === true;
    const hasKioskInvestor = options.hasKioskInvestor !== false;
    const amount = Math.max(0, Math.trunc(Number(amountInput) || 0));
    const op = String(opCode || "").toUpperCase();

    if (op === "OP-01") {
      const ras = hasNiu ? 0.82 : 1.50;
      const agentNet = Number((15 - ras).toFixed(2));
      return {
        op: op, principal: 1000, clientFee: 250, totalDebited: 1250,
        tta: 0, ras: ras, agentGross: 15, agentNet: agentNet,
        investorPart: 0, platformNet: Number((250 - 15).toFixed(2)),
        cantonPrimary: CANTONS_13.C01, cantonFee: CANTONS_13.C08
      };
    }

    if (["OP-02", "OP-03", "OP-09", "OP-11", "OP-15", "OP-31"].includes(op) || (op === "OP-08" && amount <= 5000)) {
      return {
        op: op, principal: amount, clientFee: 0, totalDebited: amount,
        tta: 0, ras: 0, agentGross: 0, agentNet: 0,
        investorPart: 0, platformNet: 0,
        cantonPrimary: selectCanton13(op).libelle, cantonFee: null
      };
    }

    let baseCommission = 50;
    if (isAtm && op === "OP-04") {
      baseCommission = 250;
    } else if (amount >= 250000) {
      baseCommission = 2500;
    } else if (amount >= 100000) {
      baseCommission = Math.round(amount * 0.01);
    } else if (amount >= 25000) {
      baseCommission = Math.round(amount * 0.012);
    } else if (amount >= 5000) {
      baseCommission = Math.round(amount * 0.015);
    }

    const tta = Math.round(amount * 0.002) + 4;
    const rasRate = hasNiu ? 0.055 : 0.10;

    const agentGross = baseCommission === 50 ? 15 : Number((baseCommission * 0.30).toFixed(2));
    const agentRas = Number((agentGross * rasRate).toFixed(2));
    const agentNet = Number((agentGross - agentRas).toFixed(2));

    const investorGross = hasKioskInvestor ? Number((baseCommission * 0.25).toFixed(2)) : 0;
    const investorRas = Number((investorGross * rasRate).toFixed(2));
    const investorNet = Number((investorGross - investorRas).toFixed(2));

    const platformNet = Number((baseCommission - agentGross - investorGross).toFixed(2));
    const totalFiscal442000 = Number((tta + agentRas + investorRas).toFixed(2));

    return {
      op: op,
      principal: amount,
      clientFee: baseCommission + tta,
      totalDebited: amount + baseCommission + tta,
      tta: tta,
      rasTotal: Number((agentRas + investorRas).toFixed(2)),
      fiscalAccount442000: totalFiscal442000,
      agentGross: agentGross,
      agentNet: agentNet,
      investorPart: investorNet,
      platformNet: platformNet,
      cantonPrimary: selectCanton13(op).libelle
    };
  }

  // 5. ARRONDI SOLIDAIRE TELCO EN ENTIERS STRICTS (PAS DE 25 FCFA -> 04-B)
  function calculerArrondi25(montantInput) {
    const m = Math.trunc(Number(montantInput) || 0);
    if (m <= 0) return { principal: 0, arrondi: 0, totalDebited: 0, targetCanton: CANTONS_13["04-B"], platformFee: 0 };
    const reste = m % 25;
    const arrondi = reste === 0 ? 0 : (25 - reste);
    return {
      principal: m,
      arrondi: arrondi,
      totalDebited: m + arrondi,
      targetCanton: CANTONS_13["04-B"],
      platformFee: 0
    };
  }

  // 6. VENTILATION MICRO-TAKAFUL UBUK.FALAH (80/20 & -50 % DÈS LE 4E MEMBRE)
  const FORMULES_FALAH = Object.freeze({
    "FLH-01": { nom: "Pack Falah Intégral (4-en-1)", tarif: 2500 },
    "FLH-02": { nom: "Falah Mobilité Moto", tarif: 500 },
    "FLH-03": { nom: "Falah Santé Urgence", tarif: 1000 },
    "FLH-04": { nom: "Falah Dignité Obsèques", tarif: 1000 },
    "FLH-05": { nom: "Falah Commerce & Échoppe", tarif: 1500 },
    "FLH-06": { nom: "Falah Agro & Élevage", tarif: 1500 }
  });

                                  
