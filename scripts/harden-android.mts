/**
 * Endurece el proyecto Android que genera Capacitor (android/). Idempotente: correr después de
 * cada `cap add android` / `cap sync android` (npm run android:sync ya lo hace).
 *
 * - Sin tráfico en claro y confiando SOLO en las CA del sistema (no en certificados que instale
 *   el usuario o un MDM): saca del medio a un proxy de inspección.
 * - Sin copias de seguridad ni transferencia a otro equipo del almacenamiento de la app.
 * - FLAG_SECURE: no hay capturas de pantalla, grabaciones ni vista previa en "recientes".
 * - Sin depuración remota del WebView (webContentsDebuggingEnabled=false en capacitor.config.json).
 *
 * La autenticidad del servidor no depende de TLS: la da la llave ML-KEM fijada en la app.
 */
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve('android/app/src/main');
if (!fs.existsSync(root)) {
  console.error('No existe android/. Corré primero: npx cap add android');
  process.exit(1);
}
const write = (f: string, s: string) => fs.writeFileSync(f, s.replace(/\r\n/g, '\n'));

// 1) network_security_config.xml
const xmlDir = path.join(root, 'res/xml');
fs.mkdirSync(xmlDir, { recursive: true });
write(
  path.join(xmlDir, 'network_security_config.xml'),
  `<?xml version="1.0" encoding="utf-8"?>
<!-- Q-Pay AR: sin HTTP en claro; solo CA del sistema (ni del usuario ni de un MDM). -->
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors>
            <certificates src="system" />
        </trust-anchors>
    </base-config>
</network-security-config>
`,
);
write(
  path.join(xmlDir, 'qpay_data_extraction_rules.xml'),
  `<?xml version="1.0" encoding="utf-8"?>
<!-- Q-Pay AR: nada se respalda en la nube ni se transfiere a otro dispositivo. -->
<data-extraction-rules>
    <cloud-backup>
        <exclude domain="root" />
        <exclude domain="file" />
        <exclude domain="database" />
        <exclude domain="sharedpref" />
        <exclude domain="external" />
    </cloud-backup>
    <device-transfer>
        <exclude domain="root" />
        <exclude domain="file" />
        <exclude domain="database" />
        <exclude domain="sharedpref" />
        <exclude domain="external" />
    </device-transfer>
</data-extraction-rules>
`,
);

// 2) AndroidManifest.xml: atributos de <application>
const manifestPath = path.join(root, 'AndroidManifest.xml');
let manifest = fs.readFileSync(manifestPath, 'utf8');
const setAttr = (name: string, value: string) => {
  const re = new RegExp(`android:${name}="[^"]*"`);
  if (re.test(manifest)) manifest = manifest.replace(re, `android:${name}="${value}"`);
  else manifest = manifest.replace('<application', `<application\n        android:${name}="${value}"`);
};
setAttr('allowBackup', 'false');
setAttr('fullBackupContent', 'false');
setAttr('dataExtractionRules', '@xml/qpay_data_extraction_rules');
setAttr('usesCleartextTraffic', 'false');
setAttr('networkSecurityConfig', '@xml/network_security_config');
write(manifestPath, manifest);

// 3) MainActivity: FLAG_SECURE
const activity = (function find(dir: string): string | undefined {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) {
      const r = find(p);
      if (r) return r;
    } else if (e.name === 'MainActivity.java') return p;
  }
})(path.join(root, 'java'));
if (!activity) throw new Error('No encontré MainActivity.java');
let src = fs.readFileSync(activity, 'utf8');
if (!src.includes('FLAG_SECURE')) {
  const pkg = src.match(/^package [^;]+;/m)?.[0];
  if (!pkg) throw new Error('MainActivity sin package');
  const cls = src.match(/public class MainActivity extends BridgeActivity \{/)?.[0];
  if (!cls) throw new Error('MainActivity con un formato inesperado');
  src = `${pkg}

import android.os.Bundle;
import android.view.WindowManager;
import com.getcapacitor.BridgeActivity;

public class MainActivity extends BridgeActivity {
    @Override
    public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        // Sin capturas, grabaciones ni miniatura en "recientes" (semilla, montos, QR).
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);
    }
}
`;
  write(activity, src);
}

console.log('Android endurecido: sin tráfico en claro, solo CA del sistema, sin backups, FLAG_SECURE.');
