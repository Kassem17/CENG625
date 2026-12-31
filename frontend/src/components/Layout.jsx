import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import { ShieldCheck, Files, Send, Inbox, Upload, LogOut, KeyRound } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
export default function Layout() {
  const { user, logout } = useAuth(); const navigate = useNavigate();
  const links = [
    ['/dashboard', 'Dashboard', ShieldCheck], ['/upload', 'Upload & share', Upload],
    ['/files/sent', 'Sent files', Send], ['/files/received', 'Received files', Inbox], ['/keys', 'Key management', KeyRound]
  ];
  return <div className="app-shell">
    <aside className="sidebar">
      <div className="brand"><span className="brand-icon"><ShieldCheck size={22}/></span><span>SecureShare</span></div>
      <div className="side-label">WORKSPACE</div>
      <nav>{links.map(([to, label, Icon]) => <NavLink key={to} to={to} className={({isActive}) => isActive ? 'nav-link active' : 'nav-link'}><Icon size={18}/>{label}</NavLink>)}</nav>
      <div className="sidebar-bottom"><div className="user-mini"><div className="avatar">{user?.name?.[0]?.toUpperCase()}</div><div><strong>{user?.name}</strong><small>{user?.email}</small></div></div><button className="nav-link logout" onClick={() => {logout(); navigate('/login')}}><LogOut size={18}/>Sign out</button></div>
    </aside>
    <main className="main-area"><header className="topbar"><span>Encrypted workspace</span><span className="secure-pill"><span/> End-to-end encrypted</span></header><div className="page-content"><Outlet/></div></main>
  </div>;
}
