import {createRoot} from 'react-dom/client';
import App from './App.tsx';
// Fuentes servidas desde la propia app: una billetera no carga recursos de terceros.
import '@fontsource-variable/dm-sans/wght.css';
import '@fontsource/jetbrains-mono/400.css';
import '@fontsource/jetbrains-mono/500.css';
import '@fontsource/jetbrains-mono/600.css';
import '@fontsource/plus-jakarta-sans/600.css';
import '@fontsource/plus-jakarta-sans/700.css';
import './index.css';

createRoot(document.getElementById('root')!).render(<App />);
