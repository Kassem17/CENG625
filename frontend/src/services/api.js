import axios from 'axios';

// In a production build the API is on the same origin; in development it runs on port 5000.
const api = axios.create({ baseURL: import.meta.env.VITE_API_URL || (import.meta.env.PROD ? '/api' : 'http://localhost:5000/api') });
api.interceptors.request.use(config => {
  const token = sessionStorage.getItem('ss_token');
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});
// An expired or revoked session returns the user to the login page.
api.interceptors.response.use(response => response, error => {
  if (error.response?.status === 401 && sessionStorage.getItem('ss_token')) {
    sessionStorage.removeItem('ss_token');
    window.location.assign('/login');
  }
  return Promise.reject(error);
});
export default api;
