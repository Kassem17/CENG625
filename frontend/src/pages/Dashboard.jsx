import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { FileLock2, Inbox, Send, Upload, ShieldCheck, UserCheck, UserPlus, Trash2 } from 'lucide-react';
import api from '../services/api';
import { useAuth } from '../context/AuthContext';
import { getVerifiedContacts, removeVerifiedContact, formatFingerprint } from '../crypto/trustStore';
export default function Dashboard() {
  const {user}=useAuth(); const [files,setFiles]=useState({sent:[],received:[]}); const [error,setError]=useState(''); const [contacts,setContacts]=useState([]);
  useEffect(()=>{setContacts(getVerifiedContacts());},[]);
  function forgetContact(id){removeVerifiedContact(id);setContacts(getVerifiedContacts());}
  useEffect(()=>{api.get('/files').then(r=>setFiles(r.data)).catch(e=>setError(e.response?.data?.message||'Could not load files'));},[]);
  return <><div className="page-heading"><div><p className="eyebrow">OVERVIEW</p><h1>Good to see you, {user?.name?.split(' ')[0]}</h1><p className="muted">Your private file-sharing workspace.</p></div><Link className="btn primary" to="/upload"><Upload size={17}/> Share a file</Link></div>
    <div className="stats-grid"><Stat icon={Send} label="Files sent" value={files.sent.length}/><Stat icon={Inbox} label="Files received" value={files.received.length}/><Stat icon={ShieldCheck} label="Encryption" value="AES-256"/></div>
    <div className="panel"><div className="panel-head"><div><h2>Security status</h2><p className="muted">Your cryptographic workspace</p></div><span className="status-tag">Protected</span></div><div className="security-row"><FileLock2/><div><strong>Client-side encryption enabled</strong><p className="muted">Files are encrypted in your browser before upload. The server stores ciphertext.</p></div></div></div>
    <div className="panel verified-contacts-panel"><div className="panel-head"><div><h2><UserCheck size={19}/> Verified users</h2><p className="muted">Contacts whose encryption and signing fingerprints you independently checked on this browser.</p></div><Link to="/upload"><UserPlus size={15}/> Add user</Link></div>
      {contacts.length===0?<p className="empty">No verified contacts yet. Open Upload & share, add a recipient, compare both fingerprints using an independent channel, and trust their keys.</p>:<div className="verified-contact-list">{contacts.map(c=><div className="verified-contact" key={c.id}><div className="avatar">{(c.name||'?')[0].toUpperCase()}</div><div className="verified-contact-info"><strong>{c.name}</strong><small>{c.email}</small><small>RSA-OAEP + RSA-PSS fingerprints verified</small></div><Link className="btn primary small" to={`/upload?recipientEmail=${encodeURIComponent(c.email)}`}><Send size={14}/> Send file</Link><button className="icon-button" title="Remove verified contact" onClick={()=>forgetContact(c.id)}><Trash2 size={15}/></button></div>)}</div>}
    </div>
    <div className="panel"><div className="panel-head"><h2>Recent sent files</h2><Link to="/files/sent">View all</Link></div>{error?<p className="error">{error}</p>:files.sent.length===0?<p className="empty">No files shared yet. Upload a file to get started.</p>:<div className="file-list">{files.sent.slice(0,5).map(f=><div className="file-row" key={f.id}><FileLock2/><div><strong>{f.originalName}</strong><small>{new Date(f.createdAt).toLocaleString()}</small></div><span className="status-tag">Encrypted</span></div>)}</div>}</div>
  </>;
}
function Stat({icon:Icon,label,value}){return <div className="stat-card"><div className="stat-icon"><Icon size={20}/></div><p>{label}</p><strong>{value}</strong></div>}
