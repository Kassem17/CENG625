import { useMemo } from 'react';
import { Fingerprint, KeyRound, ShieldCheck } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { fingerprint, deriveLoginSecret, rewrapPrivateKeys } from '../crypto/crypto';
import api from '../services/api';
import { formatFingerprint } from '../crypto/trustStore';
import { useEffect, useState } from 'react';
export default function Keys() {
  const [form,setForm]=useState({current:'',next:'',again:''});const [status,setStatus]=useState({});const [busy,setBusy]=useState(false);
  const change=e=>setForm({...form,[e.target.name]:e.target.value});
  async function changePassword(e) {
    e.preventDefault(); setStatus({});
    if (form.next.length<10) return setStatus({error:'The new password needs at least 10 characters.'});
    if (form.next!==form.again) return setStatus({error:'The new passwords do not match.'});
    setBusy(true);
    try {
      const encryptedPrivateKeyBackup=await rewrapPrivateKeys(user.encryptedPrivateKeyBackup,form.current,form.next)
        .catch(()=>{throw new Error('Current password is incorrect.');});
      const {data}=await api.post('/auth/password',{currentPassword:await deriveLoginSecret(user.email,form.current),newPassword:await deriveLoginSecret(user.email,form.next),encryptedPrivateKeyBackup});
      accept(data); setForm({current:'',next:'',again:''}); setStatus({ok:'Password changed. Other sessions are signed out.'});
    } catch(err) { setStatus({error:err.response?.data?.message||err.message}); }
    finally { setBusy(false); }
  }
  const {user,accept}=useAuth();const [enc,setEnc]=useState('');const [sig,setSig]=useState('');
  useEffect(()=>{if(user){fingerprint(user.encryptionPublicKey).then(setEnc);fingerprint(user.signingPublicKey).then(setSig);}},[user]);
  return <><div className="page-heading"><div><p className="eyebrow">CRYPTOGRAPHIC IDENTITY</p><h1>Key management</h1><p className="muted">Your public keys and identity fingerprints.</p></div></div>
    <div className="panel"><div className="security-row"><KeyRound/><div><h2>RSA-OAEP encryption key</h2><p className="muted">Used by senders to wrap file encryption keys for you.</p><code>{enc?formatFingerprint(enc):'Calculating fingerprint…'}</code></div></div><div className="security-row"><Fingerprint/><div><h2>RSA-PSS signing key</h2><p className="muted">Used to verify that a shared package was signed by its sender.</p><code>{sig?formatFingerprint(sig):'Calculating fingerprint…'}</code></div></div><div className="crypto-note"><ShieldCheck size={18}/><span>Compare these fingerprints with a trusted contact before sharing. Your private-key backup is encrypted in the browser before upload.</span></div></div>
    <form className="panel upload-panel" onSubmit={changePassword}><h2>Change password</h2><p className="muted">Your key pairs and fingerprints stay the same. There is no password reset: a forgotten password cannot be recovered.</p>
      <label>Current password<input type="password" name="current" value={form.current} onChange={change} required/></label>
      <label>New password<input type="password" name="next" value={form.next} onChange={change} required minLength="10" maxLength="128"/></label>
      <label>Repeat new password<input type="password" name="again" value={form.again} onChange={change} required/></label>
      {status.error&&<div className="error">{status.error}</div>}{status.ok&&<div className="success">{status.ok}</div>}
      <button className="btn secondary full" disabled={busy}>{busy?'Re-encrypting keys…':'Change password'}</button></form>
  </>;
}
