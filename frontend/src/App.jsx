import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider } from './context/AuthContext';
import ProtectedRoute from './components/ProtectedRoute';
import Layout from './components/Layout';
import { Login, Register } from './pages/AuthPages';
import Dashboard from './pages/Dashboard';
import Upload from './pages/Upload';
import FilesPage from './pages/Files';
import Keys from './pages/Keys';
import './styles.css';

function Private({children}) { return <ProtectedRoute><Layout/></ProtectedRoute>; }
export default function App() {
  return <BrowserRouter><AuthProvider><Routes>
    <Route path="/login" element={<Login/>}/><Route path="/register" element={<Register/>}/>
    <Route element={<ProtectedRoute><Layout/></ProtectedRoute>}>
      <Route path="/dashboard" element={<Dashboard/>}/><Route path="/upload" element={<Upload/>}/>
      <Route path="/files/sent" element={<FilesPage mode="sent"/>}/><Route path="/files/received" element={<FilesPage mode="received"/>}/>
      <Route path="/keys" element={<Keys/>}/>
    </Route>
    <Route path="*" element={<Navigate to="/dashboard" replace/>}/>
  </Routes></AuthProvider></BrowserRouter>;
}
