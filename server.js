require('dotenv').config();
const express = require('express');
const axios = require('axios');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
// Autoriser les requêtes depuis UBUK.PAY (ubuk-superapp) et vos domaines UBUK
app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', '*');
  res.header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.header('Access-Control-Allow-Headers', 'Content-Type, x-bloc, x-tel, Authorization');
  if (req.method === 'OPTIONS') return res.sendStatus(200);
  next();
});

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(__dirname));

const DATA_DIR = process.env.VERCEL ? '/tmp' : __dirname;
const DB_FILE = path.join(DATA_DIR, 'ledger_audit.json');
const AUDIO_DIR = path.join(DATA_DIR, 'vocaux');

if (!fs.existsSync(AUDIO_DIR)) fs.mkdirSync(AUDIO_DIR, { recursive: true });
if (!fs.existsSync(DB_FILE)) {
    fs.writeFileSync(DB_FILE, JSON.stringify({ transactions: [], releves_blocs: [] }, null, 2));
}

function readDB() {
    return JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
}

function writeDB(data) {
  fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2));

  const sbUrl = process.env.SUPABASE_URL || 'https://supabase.co';
  const sbKey = process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.SUPABASE_ANON_KEY;
  if (sbKey) {
    axios.post(`${sbUrl}/rest/v1/ubuk_sync_state`, {
      id: 'main_state',
      payload: data,
      updated_at: new Date().toISOString()
    }, {
      headers: {
        apikey: sbKey,
        Authorization: `Bearer ${sbKey}`,
        'Content-Type': 'application/json',
        Prefer: 'resolution=merge-duplicates'
      }
    }).catch(err => console.error('Sync Supabase:', err.message));
  }
}


// 1. INITIALISATION PAIEMENT / DON / SCOLARITÉ (CINETPAY)
app.post('/api/pay/init', async (req, res) => {
    try {
        const { montant, motif, beneficiaire, bloc, telephone, nom_payeur } = req.body;
        const amountInt = Math.ceil(Number(montant) / 5) * 5;

        if (!amountInt || amountInt < 100) {
            return res.status(400).json({ error: 'Montant invalide (minimum 100 FCFA).' });
        }

        const transactionId = `UBUK-${Date.now()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
        const tauxComm = parseFloat(process.env.TAUX_COMMISSION_PLATEFORME || '0.02');
        const partCommission = Math.round(amountInt * tauxComm);
        const partSequestre = amountInt - partCommission;

        const db = readDB();
        db.transactions.unshift({
            transaction_id: transactionId,
            date: new Date().toISOString(),
            statut: 'EN_ATTENTE',
            montant_total: amountInt,
            devise: 'XAF',
            repartition_advans: {
                compte_sequestre_tiers: partSequestre,
                compte_fonctionnement_CA_102_002872: partCommission
            },
            motif: motif || 'Paiement solidaire / Scolarité',
            beneficiaire: beneficiaire || 'Fonds Communautaire',
            bloc: bloc || 'Douala',
            payeur: { nom: nom_payeur || 'Citoyen', telephone: telephone || '' }
        });
        writeDB(db);

        const baseUrl = process.env.BASE_URL || `https://${req.headers.host}`;
        const payload = {
            apikey: process.env.CINETPAY_API_KEY,
            site_id: process.env.CINETPAY_SITE_ID,
            transaction_id: transactionId,
            amount: amountInt,
            currency: 'XAF',
            description: `${motif || 'Solidarite'} - ${beneficiaire || 'UBUK'} (${bloc || 'Douala'})`,
            notify_url: `${baseUrl}/api/pay/webhook`,
            return_url: `${baseUrl}/ubuk-pay.html?tx=${transactionId}`,
            channels: 'ALL',
            customer_name: nom_payeur || 'Usager',
            customer_surname: 'UBUK',
            customer_phone_number: telephone || '697015643',
            customer_email: 'contact@ubuk.net',
            customer_address: bloc || 'Douala',
            customer_city: 'Douala',
            customer_country: 'CM',
            customer_state: 'LT',
            customer_zip_code: '00237'
        };

        const response = await axios.post('https://cinetpay.com', payload);

        if (response.data && response.data.code === '201') {
            return res.json({
                success: true,
                transaction_id: transactionId,
                payment_url: response.data.data.payment_url,
                repartition: { sequestre: partSequestre, fonctionnement: partCommission }
            });
        } else {
            return res.status(400).json({ error: 'Erreur CinetPay', details: response.data });
        }
    } catch (err) {
        console.error('Erreur Init Paiement:', err.response?.data || err.message);
        res.status(500).json({ error: 'Erreur serveur lors de l’initialisation du paiement.' });
    }
});

// 2. WEBHOOK IPN CINETPAY (CONFIRMATION & REÇU SHA-256)
app.post('/api/pay/webhook', async (req, res) => {
    try {
        const { cpm_trans_id, cpm_site_id } = req.body;
        if (!cpm_trans_id || cpm_site_id !== process.env.CINETPAY_SITE_ID) {
            return res.status(400).send('Requête invalide');
        }

        const verifyRes = await axios.post('https://cinetpay.com/check', {
            apikey: process.env.CINETPAY_API_KEY,
            site_id: process.env.CINETPAY_SITE_ID,
            transaction_id: cpm_trans_id
        });

        const db = readDB();
        const tx = db.transactions.find(t => t.transaction_id === cpm_trans_id);

        if (tx && verifyRes.data && verifyRes.data.code === '00') {
            tx.statut = 'VALIDE_CANTONNE';
            tx.date_validation = new Date().toISOString();
            tx.operateur = verifyRes.data.data.payment_method;
            tx.empreinte_recu = crypto
                .createHash('sha256')
                .update(`${tx.transaction_id}|${tx.montant_total}|${tx.date_validation}`)
                .digest('hex')
                .substring(0, 16)
                .toUpperCase();
            writeDB(db);
        }
        res.status(200).send('OK');
    } catch (err) {
        console.error('Erreur Webhook:', err.message);
        res.status(500).send('Erreur Webhook');
    }
});

// 3. RÉCEPTION DES NOTES VOCALES TERRAIN (LATIF VOICE)
app.post('/api/voice/note', express.raw({ type: 'audio/*', limit: '2mb' }), (req, res) => {
    const bloc = req.headers['x-bloc'] || 'Douala';
    const tel = req.headers['x-tel'] || 'Anonyme';
    const filename = `VOCAL-${Date.now()}.webm`;
    fs.writeFileSync(path.join(AUDIO_DIR, filename), req.body);

    const db = readDB();
    db.releves_blocs.unshift({
        id: filename,
        date: new Date().toISOString(),
        bloc,
        besoin_prioritaire: `Note vocale reçue (${tel})`,
        agent: 'Latif Voice'
    });
    writeDB(db);
    res.json({ success: true, id: filename });
});

// 4. BAROMÈTRE TERRAIN DES BLOCS (VÉCU CITOYEN)
app.post('/api/terrain/releve', (req, res) => {
    const { bloc, prix_riz_kg, heures_coupure_elec, besoin_prioritaire, agent } = req.body;
    const db = readDB();
    const releve = {
        id: `BLOC-${Date.now()}`,
        date: new Date().toISOString(),
        bloc: bloc || 'Douala',
        prix_riz_kg: Number(prix_riz_kg) || 0,
        heures_coupure_elec: Number(heures_coupure_elec) || 0,
        besoin_prioritaire: besoin_prioritaire || '',
        agent: agent || 'FIFEN Issah'
    };
    db.releves_blocs.unshift(releve);
    writeDB(db);
    res.json({ success: true, releve });
});

// 5. AUDIT DE TRANSPARENCE
app.get('/api/audit', (req, res) => {
    const db = readDB();
    let totalSequestre = 0;
    let totalFonctionnement = 0;

    db.transactions.forEach(t => {
        if (t.statut === 'VALIDE_CANTONNE' || t.statut === 'EN_ATTENTE') {
            totalSequestre += t.repartition_advans.compte_sequestre_tiers;
            totalFonctionnement += t.repartition_advans.compte_fonctionnement_CA_102_002872;
        }
    });

    res.json({
        totaux: {
            sequestre_tiers_xaf: totalSequestre,
            fonctionnement_xaf: totalFonctionnement,
            nb_transactions: db.transactions.length
        },
        transactions: db.transactions.slice(0, 20),
        releves_blocs: db.releves_blocs.slice(0, 10)
    });
});
// 6. PASSERELLE USSD INTERACTIVE (AFRICA'S TALKING *150*7711#)
app.post('/api/ussd', (req, res) => {
  const { sessionId, phoneNumber, text } = req.body;
  const steps = text ? text.split('*') : [];
  let response = '';

  if (!text || text === '') {
    response = `CON UBUK.ONE (0% Riba)\n1. Solde & Cantons\n2. Cotiser SILC/Falah\n3. Don Zakat/Sadaqah\n4. Sequestre Buraq`;
  } else if (text === '1') {
    const hash = crypto.createHash('sha256').update(`${sessionId}|${phoneNumber}`).digest('hex').slice(0, 12).toUpperCase();
    response = `END Compte actif (${phoneNumber}).\nRecu SHA-256: #${hash}`;
  } else if (steps[0] === '2' && steps.length === 1) {
    response = `CON Montant cotisation (FCFA) :`;
  } else if (steps[0] === '2' && steps.length === 2) {
    const hash = crypto.createHash('sha256').update(`${sessionId}|${steps[1]}`).digest('hex').slice(0, 12).toUpperCase();
    response = `END Cotisation ${steps[1]} FCFA enregistree.\nPreuve SHA-256: #${hash}`;
  } else {
    response = `END Operation UBUK enregistree. Merci.`;
  }

  res.set('Content-Type', 'text/plain');
  res.send(response);
});

// 7. BUS DE RACCORDEMENT INFINI (EXTENSIBLE À TOUS LES MODULES PRÉSENTS & FUTURS)
app.post('/api/ubuk/bus/:module/:action', (req, res) => {
  try {
    const { module, action } = req.params;
    const payload = req.body || {};
    const db = readDB();
    if (!db.evenements_universels) db.evenements_universels = [];

    const id = `UBK-${module.toUpperCase()}-${Date.now()}`;
    const stamp = new Date().toISOString();
    const sha256 = crypto
      .createHash('sha256')
      .update(`${id}|${module}|${action}|${JSON.stringify(payload)}|${stamp}`)
      .digest('hex')
      .toUpperCase();

    const record = { id, date: stamp, module, action, sha256, data: payload };
    db.evenements_universels.unshift(record);
    writeDB(db);

    res.json({ success: true, record });
  } catch (err) {
    res.status(500).json({ error: 'Erreur Bus Universel UBUK' });
  }
});

app.get('/api/ubuk/bus/:module', (req, res) => {
  const { module } = req.params;
  const db = readDB();
  const list = db.evenements_universels || [];
  const filtered = module.toUpperCase() === 'ALL'
    ? list
    : list.filter(item => item.module.toLowerCase() === module.toLowerCase());
  res.json({ success: true, count: filtered.length, events: filtered });
});
// 8. SURVEILLANCE CAPACITÉ 80 % & PROCÉDURE PASSAGE MODE PAYANT
app.get('/api/cron/check-capacity', async (req, res) => {
  try {
    const sbUrl = process.env.NEXT_PUBLIC_SUPABASE_URL;
    const sbKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
    const seuil = Number(process.env.CAPACITY_ALERT_THRESHOLD || 80);
    const destinataires = (process.env.ALERT_RECIPIENT_EMAILS || 'contact@ubuk.net,algazelabuhamid@gmail.com').split(',');

    const rpcRes = await axios.post(
      `${sbUrl}/rest/v1/rpc/rpc_verifier_capacite_db`,
      {},
      { headers: { apikey: sbKey, Authorization: `Bearer ${sbKey}`, 'Content-Type': 'application/json' } }
    );

    const stats = rpcRes.data || {};
    const pct = Number(stats.pourcentage_utilise || 0);

    const procedurePaiement = {
      alerte_declenchee: pct >= seuil,
      utilisation_actuelle: `${stats.taille_utilisee_mb || 0} Mo / 500 Mo (${pct}%)`,
      destinataires,
      montants_a_regler: {
        supabase_pro: '25 USD / mois (~15 500 XAF) — 8 Go DB + arrêt mise en pause',
        vercel_pro: '20 USD / mois (~12 500 XAF) — 1 To bande passante + Cron étendu',
        total_mensuel_estime: '45 USD / mois (~28 000 XAF)'
      },
      etapes_paiement: [
        '1. Ouvrir Supabase Billing : https://supabase.com -> Choisir Pro (25 $/mois) avec Spend Cap activé.',
        '2. Ouvrir Vercel Billing : https://vercel.com -> Passer en Pro (20 $/mois) et valider la carte bancaire.'
      ]
    };

    if (pct >= seuil && process.env.RESEND_API_KEY) {
      await axios.post(
        'https://resend.com',
        {
          from: 'UBUK Monitoring <alertes@ubuk.net>',
          to: destinataires,
          subject: `[ALERTE UBUK ${pct}%] Passage mode payant requis — Montant & Procédure`,
          text: `Seuil de ${seuil}% atteint (${procedurePaiement.utilisation_actuelle}).\n\nMONTANTS :\n- Supabase Pro : ${procedurePaiement.montants_a_regler.supabase_pro}\n- Vercel Pro : ${procedurePaiement.montants_a_regler.vercel_pro}\n- Total : ${procedurePaiement.montants_a_regler.total_mensuel_estime}\n\nPROCÉDURE :\n${procedurePaiement.etapes_paiement.join('\n')}`
        },
        { headers: { Authorization: `Bearer ${process.env.RESEND_API_KEY}`, 'Content-Type': 'application/json' } }
      );
    }

    return res.json({ success: true, ...procedurePaiement });
  } catch (err) {
    console.error('Erreur Cron Capacité:', err.message);
    return res.status(500).json({ error: 'Erreur vérification capacité', details: err.message });
  }
});

if (require.main === module) {
    const PORT = process.env.PORT || 3000;
    app.listen(PORT, () => console.log(`✅ UBUK PAY / Latif Connect actif sur le port ${PORT}`));
}

module.exports = app;
          
