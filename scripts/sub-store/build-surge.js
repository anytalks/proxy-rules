/**
 * Sub-Store Script Operator: Assemble unified Surge profile from:
 *   $files[0]: config/surge-base.conf
 *   $files[1]: config/groups.json
 *   $files[2]: generated/surge-rules.conf
 *
 * Arguments (via script URL hash):
 *   collection      - Sub-Store collection name holding Surge nodes (default: Surge-Nodes)
 *   privateFile     - Sub-Store local file name holding private secrets JSON (default: surge-private)
 *   groupsOverride  - Sub-Store local file name holding group node overrides JSON (default: groups-override)
 *   managed         - Set to "0" to disable #!MANAGED-CONFIG header (default: enabled)
 */
async function operator(input, targetPlatform, context) {
  const args = typeof $arguments !== 'undefined' && $arguments ? $arguments : {};
  const collectionName = args.collection || 'Surge-Nodes';
  const privateFile = args.privateFile || 'surge-private';
  const groupsOverrideFile = args.groupsOverride || 'groups-override';

  const files = Array.isArray(input?.$files) ? input.$files : [];
  if (files.length < 3) {
    throw new Error(`build-surge.js requires 3 input files, got ${files.length}`);
  }

  let baseConf = String(files[0] || '');
  const groupSpec = JSON.parse(files[1]);
  const rulesText = String(files[2] || '').trim();

  // Surge producer returns newline-separated "Name=type,..." lines directly
  const rawProxyText = await produceArtifact({
    type: 'collection',
    name: collectionName,
    platform: 'Surge',
  });

  const cleanedProxyArr = String(rawProxyText || '')
    .replace(/\r\n/g, '\n')
    .split('\n')
    .map((line) => line.trim())
    .filter((t) => t && t !== '[Proxy]' && !t.startsWith('#!') && t.includes('='));

  const allProxyNames = cleanedProxyArr
    .map((line) => line.split('=')[0].trim())
    .filter(Boolean);

  if (allProxyNames.length === 0) {
    throw new Error(`Collection "${collectionName}" returned 0 Surge proxies`);
  }

  const cleanedProxyLines = cleanedProxyArr.join('\n');

  // Optional local-only Surge secrets (external-controller-access, ca-passphrase, ca-p12)
  let priv = {};
  if (privateFile) {
    try {
      const rawPrivate = await produceArtifact({
        type: 'file',
        name: privateFile,
      });
      if (rawPrivate && String(rawPrivate).trim()) {
        priv = JSON.parse(String(rawPrivate));
      }
    } catch (err) {
      console.log(`[build-surge] Skipping privateFile "${privateFile}": ${err?.message || err}`);
    }
  }

  const controllerLine = priv.externalControllerAccess
    ? `external-controller-access = ${priv.externalControllerAccess}`
    : '';
  const mitmCaLines =
    priv.caPassphrase && priv.caP12
      ? `ca-passphrase = ${priv.caPassphrase}\nca-p12 = ${priv.caP12}`
      : '';

  const filterNames = (names, includeRegex, excludeRegex) => {
    const inc = includeRegex ? new RegExp(includeRegex) : null;
    const exc = excludeRegex ? new RegExp(excludeRegex) : null;
    return names.filter((n) => (!inc || inc.test(n)) && (!exc || !exc.test(n)));
  };

  const dedupe = (arr) => [...new Set(arr.filter(Boolean))];

  const surgeDefaults = groupSpec.surgeDefaults || {
    url: 'http://cp.cloudflare.com/generate_204',
    interval: 2000,
  };

  let groupOverrides = {};
  if (groupsOverrideFile) {
    try {
      const rawOv = await produceArtifact({
        type: 'file',
        name: groupsOverrideFile,
      });
      if (rawOv && String(rawOv).trim()) {
        const parsedOv = JSON.parse(String(rawOv));
        groupOverrides = parsedOv?.groups || parsedOv || {};
      }
    } catch (err) {
      console.log(`[build-surge] Skipping groupsOverride "${groupsOverrideFile}": ${err?.message || err}`);
    }
  }

  const groupLines = (groupSpec.groups || []).map((g) => {
    const ov = groupOverrides[g.name];
    if (ov && ov.mode) {
      if (ov.mode === 'all') {
        if (g.type === 'auto') {
          const stype = g.surgeType || 'smart';
          return `${g.name} = ${stype}, ${allProxyNames.join(', ')}, url=${surgeDefaults.url}, interval=${surgeDefaults.interval}, no-alert=0, hidden=0, include-all-proxies=0`;
        }
        const members = dedupe([...(g.fixed || []), ...(g.fixedAfter || [])]);
        return `${g.name} = select, ${(members.length > 0 ? members : ['DIRECT']).join(', ')}, no-alert=0, hidden=0, include-all-proxies=1`;
      }
      if (ov.mode === 'fixed-only' && g.type === 'select') {
        const members = dedupe([...(g.fixed || []), ...(g.fixedAfter || [])]);
        return `${g.name} = select, ${(members.length > 0 ? members : ['DIRECT']).join(', ')}, no-alert=0, hidden=0, include-all-proxies=0`;
      }
      if (ov.mode === 'custom') {
        const picked = (Array.isArray(ov.surgeNodes) ? ov.surgeNodes : []).filter((n) =>
          allProxyNames.includes(n),
        );
        if (g.type === 'auto') {
          const members = picked.length > 0 ? picked : allProxyNames;
          const stype = g.surgeType || 'smart';
          return `${g.name} = ${stype}, ${members.join(', ')}, url=${surgeDefaults.url}, interval=${surgeDefaults.interval}, no-alert=0, hidden=0, include-all-proxies=0`;
        }
        const members = dedupe([...(g.fixed || []), ...picked, ...(g.fixedAfter || [])]);
        return `${g.name} = select, ${(members.length > 0 ? members : ['DIRECT']).join(', ')}, no-alert=0, hidden=0, include-all-proxies=0`;
      }
    }

    if (g.type === 'auto') {
      const matched = filterNames(allProxyNames, g.includeRegex, g.excludeRegex);
      const members = matched.length > 0 ? matched : allProxyNames;
      const stype = g.surgeType || 'smart';
      return `${g.name} = ${stype}, ${members.join(', ')}, url=${surgeDefaults.url}, interval=${surgeDefaults.interval}, no-alert=0, hidden=0, include-all-proxies=0`;
    }

    if (g.includeRegex) {
      const matched = filterNames(allProxyNames, g.includeRegex, g.excludeRegex);
      const members = dedupe([
        ...(g.fixed || []),
        ...(matched.length > 0 ? matched : allProxyNames),
        ...(g.fixedAfter || []),
      ]);
      return `${g.name} = select, ${members.join(', ')}, no-alert=0, hidden=0, include-all-proxies=0`;
    }

    const members = dedupe([...(g.fixed || []), ...(g.fixedAfter || [])]);
    const incAll = g.includeAll ? 1 : 0;
    return `${g.name} = select, ${members.join(', ')}, no-alert=0, hidden=0, include-all-proxies=${incAll}`;
  });

  let output = baseConf
    .replace(/\r\n/g, '\n')
    .replace('# {{EXTERNAL_CONTROLLER}}', controllerLine)
    .replace('# {{PROXY_SECTION}}', cleanedProxyLines)
    .replace('# {{PROXY_GROUP_SECTION}}', groupLines.join('\n'))
    .replace('# {{RULE_SECTION}}', rulesText)
    .replace('# {{MITM_CA}}', mitmCaLines);

  // Add #!MANAGED-CONFIG header when served over HTTP
  const req = input?.$options?._req || (typeof $options !== 'undefined' ? $options?._req : null);
  if (args.managed !== '0' && req && req.headers?.host) {
    const proto = String(req.headers['x-forwarded-proto'] || 'http').split(',')[0].trim();
    const host = String(req.headers['x-forwarded-host'] || req.headers.host).split(',')[0].trim();
    const backendPrefix =
      typeof process !== 'undefined' && process.env?.SUB_STORE_FRONTEND_BACKEND_PATH
        ? String(process.env.SUB_STORE_FRONTEND_BACKEND_PATH).replace(/\/$/, '')
        : '';
    const reqPath = req.originalUrl || req.url || `/api/file/${encodeURIComponent(input?.$file?.name || 'Surge-Config')}`;
    const fullPath =
      backendPrefix && backendPrefix !== '/' && !reqPath.startsWith(backendPrefix + '/')
        ? `${backendPrefix}${reqPath.startsWith('/') ? reqPath : '/' + reqPath}`
        : reqPath;
    output = `#!MANAGED-CONFIG ${proto}://${host}${fullPath} interval=86400 strict=false\n${output}`;
  }

  return {
    ...input,
    $content: output.trimEnd() + '\n',
  };
}
