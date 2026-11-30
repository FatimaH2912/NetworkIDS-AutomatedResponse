import React from 'react';
import ReactDOM from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import { MotionConfig } from 'motion/react';
import './fonts/fonts.css';
import { applyTheme } from './theme.js';
import { initStill } from './components/Sky.jsx';
import './styles.css';
import App from './App.jsx';
import { AuthProvider } from './lib/auth.jsx';

applyTheme();
initStill();

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <MotionConfig reducedMotion="user">
      <BrowserRouter>
        <AuthProvider>
          <App />
        </AuthProvider>
      </BrowserRouter>
    </MotionConfig>
  </React.StrictMode>,
);
