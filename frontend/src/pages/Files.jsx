import { useEffect, useRef, useState } from 'react';
import { Download, FileLock2, FileSearch, CheckCircle2, XCircle, Trash2 } from 'lucide-react';
import api from '../services/api';
import { useAuth } from '../context/AuthContext';
import { unlockPrivateKeys, decryptSharedFile, fingerprint, verifySharedFilePackage } from '../crypto/crypto';
import { formatFingerprint, isSigningKeyTrusted, saveTrustedSigningKey, requireTrustedSender } from '../crypto/trustStore';

export default function FilesPage({mode='received'}) {
  const {user}=useAuth(); const [items,setItems]=useState([]); const [error,setError]=useState(''); const [busy,setBusy]=useState('');
  const [password,setPassword]=useState(''); const [selected,setSelected]=useState(null); const [notice,setNotice]=useState('');
  const [senderKey,setSenderKey]=useState(null); const [senderFingerprintInput,setSenderFingerprintInput]=useState(''); const [senderTrusted,setSenderTrusted]=useState(false); const [senderKeyLoading,setSenderKeyLoading]=useState(false); const [dialogOpen,setDialogOpen]=useState(false); const [signatureReport,setSignatureReport]=useState(null); const [reportLoading,setReportLoading]=useState(false);
  const openFile=useRef(null); // ignores late responses that belong to a previously opened file
  const load=()=>api.get('/files').then(r=>setItems(r.data[mode])).catch(e=>setError(e.response?.data?.message||'Could not load files'));
  useEffect(()=>{setItems([]);setError('');setNotice('');closeDialog();load();},[mode]);
  function resetDialog(){setPassword('');setError('');setNotice('');setSignatureReport(null);setSenderKey(null);setSenderTrusted(false);setSenderFingerprintInput('');setReportLoading(false);}
  function openDialog(item,inspect){resetDialog();openFile.current=item.id;setSelected(item);setDialogOpen(true);prepareSenderVerification(item);if(inspect)inspectSignature(item);}
  function closeDialog(){openFile.current=null;setDialogOpen(false);setSelected(null);setPassword('');setError('');setSignatureReport(null);}
  async function prepareSenderVerification(item) {
    setSenderKey(null); setSenderFingerprintInput(''); setSenderTrusted(false); setSenderKeyLoading(true);
    try {
      const {data}=await api.get(`/files/${item.id}`);
      const owner=data.file.owner;
      if (openFile.current!==item.id) return;
      const fp=await fingerprint(owner.signingPublicKey);
      setSenderKey({id:String(owner.id),name:owner.name,email:owner.email,publicKey:owner.signingPublicKey,fingerprint:fp});
      setSenderTrusted(isSigningKeyTrusted(String(owner.id),fp));
    } catch(e) { if (openFile.current===item.id) setError(e.response?.data?.message||'Could not load sender signing key'); }
    finally { setSenderKeyLoading(false); }
  }
  function verifySenderKey() {
    if (!senderKey) return;
    const ok=saveTrustedSigningKey(senderKey.id,senderKey.fingerprint,senderFingerprintInput);
    setSenderTrusted(ok);
    if (!ok) setError('Sender fingerprint mismatch. Contact the sender through a trusted independent channel.');
    else setError('');
  }
  async function inspectSignature(item) {
    setError(''); setSignatureReport(null); setReportLoading(true);
    try {
      const [{data}, bytes] = await Promise.all([api.get(`/files/${item.id}`), api.get(`/files/${item.id}/ciphertext`, {responseType:'arraybuffer'})]);
      const owner=data.file.owner; const fp=await fingerprint(owner.signingPublicKey);
      const report=await verifySharedFilePackage(bytes.data, data.file, owner.signingPublicKey);
      if (openFile.current!==item.id) return;
      setSenderKey({id:String(owner.id),name:owner.name,email:owner.email,publicKey:owner.signingPublicKey,fingerprint:fp});
      setSenderTrusted(isSigningKeyTrusted(String(owner.id),fp));
      setSignatureReport({...report, signer:owner.name || owner.email || 'Unknown sender', fingerprint:fp, trusted:isSigningKeyTrusted(String(owner.id),fp)});
    } catch(e) { if (openFile.current===item.id) setError(e.response?.data?.message || e.message || 'Could not inspect signature'); }
    finally { setReportLoading(false); }
  }
  async function download(item) {
    setError('');setNotice('');setBusy(item.id);
    try {
      if (!senderKey || !senderTrusted || !isSigningKeyTrusted(senderKey.id,senderKey.fingerprint)) throw new Error('Verify the sender signing-key fingerprint through a trusted separate channel before decrypting.');
      const {data}=await api.get(`/files/${item.id}`);
      const response=await api.get(`/files/${item.id}/ciphertext`,{responseType:'arraybuffer'});
      // Check the key in THIS response and verify with that exact key.
      const signingKey=await requireTrustedSender(data.file.owner,senderKey.id);
      const privateKeys=await unlockPrivateKeys(user.encryptedPrivateKeyBackup,password)
        .catch(()=>{throw new Error('Wrong account password: your private keys could not be unlocked.');});
      const blob=await decryptSharedFile(response.data,data.file,privateKeys.encryptionPrivate,signingKey);
      const url=URL.createObjectURL(blob); const a=document.createElement('a');a.href=url;a.download=data.file.manifest.originalName;a.click();URL.revokeObjectURL(url);
      setNotice('Signature verified and file decrypted successfully.');
      return true;
    } catch(e){setError(e.response?.data?.message||e.message||'Download failed'); return false;}
    finally{setBusy('');}
  }
  async function revoke(item, recipient) {
    if (!window.confirm(`Revoke access for ${recipient.email}? Copies already downloaded cannot be recalled.`)) return;
    setError('');setNotice('');
    try { const {data}=await api.post(`/files/${item.id}/revoke`,{recipientId:recipient.id});setNotice(data.message);await load(); }
    catch(e){setError(e.response?.data?.message||'Could not revoke access');}
  }
  async function remove(item) {
    if (!window.confirm(`Delete "${item.originalName}" from the server for everyone?`)) return;
    setError('');setNotice('');
    try { const {data}=await api.delete(`/files/${item.id}`);setNotice(data.message);await load(); }
    catch(e){setError(e.response?.data?.message||'Could not delete the file');}
  }
  return <><div className="page-heading"><div><p className="eyebrow">YOUR FILES</p><h1>{mode==='sent'?'Sent files':'Received files'}</h1><p className="muted">{mode==='sent'?'Files you have encrypted and shared.':'Files shared securely with you.'}</p></div></div>
    <div className="panel">{!dialogOpen&&error&&<div className="error">{error}</div>}{notice&&<div className="success">{notice}</div>}
      {items.length===0?<p className="empty">No {mode} files yet.</p>:<div className="file-list">{items.map(f=><div className="file-row file-row-large" key={f.id}><div className="file-type"><FileLock2/></div><div className="file-info"><strong>{f.originalName}</strong><small>{mode==='received'?`From ${f.owner?.name||f.owner?.email||'sender'} · `:''}{new Date(f.createdAt).toLocaleString()}</small></div>
        {mode==='received'?<><button className="btn secondary small" onClick={()=>openDialog(f,false)}><Download size={15}/> Decrypt</button><button className="btn secondary small" onClick={()=>openDialog(f,true)}><FileSearch size={15}/> Signature details</button></>
          :<div className="recipient-access">{f.recipients?.map(r=><span className="chip" key={r.id}>{r.email}{r.revoked?<em> (revoked)</em>:<button type="button" onClick={()=>revoke(f,r)}>Revoke</button>}</span>)}<button className="btn secondary small" onClick={()=>remove(f)}><Trash2 size={15}/> Delete</button></div>}
      </div>)}</div>}
    </div>
    {dialogOpen&&selected&&<div className="modal-backdrop" onMouseDown={e=>{if(e.target===e.currentTarget)closeDialog()}}><div className="modal modal-wide" onMouseDown={e=>e.stopPropagation()}><button className="modal-close" onClick={closeDialog}>×</button><h2>Verify sender & decrypt</h2><p className="muted">Before accepting a signature, independently verify the sender's RSA-PSS fingerprint. This prevents an untrusted substituted signing key from being treated as the sender's identity.</p>
      {senderKeyLoading?<p>Calculating sender fingerprint…</p>:senderKey&&<div className="recipient-verification"><strong>{senderKey.name} ({senderKey.email})</strong><p>RSA-PSS signing fingerprint</p><code className="fingerprint-value">{formatFingerprint(senderKey.fingerprint)}</code>{senderTrusted?<div className="success">Sender signing key is trusted in this browser.</div>:<><label>Fingerprint obtained independently from the sender<input value={senderFingerprintInput} onChange={e=>setSenderFingerprintInput(e.target.value)} placeholder="Paste independently verified fingerprint"/></label><button type="button" className="btn secondary full" onClick={verifySenderKey}>Compare and trust sender key</button></>}</div>}
      <button type="button" className="btn secondary full" disabled={reportLoading} onClick={()=>inspectSignature(selected)}><FileSearch size={15}/>{reportLoading?'Checking package…':'Refresh signature details'}</button>
      {signatureReport&&<section className="signature-report"><div className="panel-head"><h3>Digital signature details</h3><span className={signatureReport.packageValid?'status-tag':'error'}>{signatureReport.packageValid?'Package checks passed':'Verification issues'}</span></div>
        <p><strong>Signer:</strong> {signatureReport.signer}</p><p><strong>Algorithm:</strong> RSA-PSS · 3072-bit · SHA-256</p><p><strong>Signing-key fingerprint:</strong><code className="fingerprint-value">{formatFingerprint(signatureReport.fingerprint)}</code></p>
        <p className={signatureReport.trusted?'success':'error'}>{signatureReport.trusted?'Signing key is trusted on this browser.':'Signing key is not independently trusted yet.'}</p>
        {Object.entries(signatureReport.checks).map(([id,c])=><div className="verification-line" key={id}>{c.passed?<CheckCircle2 size={16}/>:<XCircle size={16}/>}<div><strong>{c.label}: {c.passed?'PASS':'FAIL'}</strong><small>{c.detail}</small></div></div>)}
        <details><summary>View RSA-PSS signature (Base64)</summary><code className="signature-blob">{signatureReport.signature}</code></details><details><summary>View signed manifest</summary><pre>{JSON.stringify(signatureReport.manifest,null,2)}</pre></details>
        <p className="hint">A valid signature links this manifest to the supplied public key. Real-world signer identity depends on independently verifying the fingerprint. AES-GCM authentication is performed only when the file is decrypted.</p>
      </section>}
      {error&&<div className="error" role="alert">{error}</div>}
      <label>Account password<input type="password" value={password} onChange={e=>setPassword(e.target.value)} autoFocus/></label><button className="btn primary full" disabled={!!busy||!password||!senderTrusted||senderKeyLoading} onClick={async()=>{const ok=await download(selected);if(ok){closeDialog();setNotice('Signature verified and file decrypted successfully.')}}}>{busy?'Verifying…':'Verify signature & decrypt'}</button></div></div>}
  </>;
}
