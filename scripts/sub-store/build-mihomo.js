/**
 * Sub-Store Script Operator: Assemble unified Clash/Mihomo profile from:
 *   $files[0]: config/mihomo-base.yaml
 *   $files[1]: config/groups.json
 *   $files[2]: generated/mihomo-routing.yaml
 *
 * Arguments (via script URL hash):
 *   collection      - Sub-Store collection name holding Clash/Mihomo nodes (default: Clash-Nodes)
 *   groupsOverride  - Sub-Store local file name holding group node overrides JSON (default: groups-override)
 */
async function operator(input, targetPlatform, context) {
  const args = typeof $arguments !== 'undefined' && $arguments ? $arguments : {};
  const collectionName = args.collection || 'Clash-Nodes';
  const groupsOverrideFile = args.groupsOverride || 'groups-override';

  const VALID_SURGE_TYPES = new Set(['select', 'smart', 'url-test', 'fallback', 'load-balance']);

  const files = Array.isArray(input?.$files) ? input.$files : [];
  if (files.length < 3) {
    throw new Error(`build-mihomo.js requires 3 input files, got ${files.length}`);
  }

  const base = yaml.safeLoad(files[0]) || {};
  const groupSpec = JSON.parse(files[1]);
  const routing = yaml.safeLoad(files[2]) || {};

  const proxies = await produceArtifact({
    type: 'collection',
    name: collectionName,
    platform: 'ClashMeta',
    produceType: 'internal',
    produceOpts: {
      'delete-underscore-fields': true,
    },
  });

  if (!Array.isArray(proxies) || proxies.length === 0) {
    throw new Error(`Collection "${collectionName}" returned 0 ClashMeta proxies`);
  }

  const allProxyNames = proxies.map((p) => p.name).filter(Boolean);

  const filterNames = (names, includeRegex, excludeRegex) => {
    const inc = includeRegex ? new RegExp(includeRegex) : null;
    const exc = excludeRegex ? new RegExp(excludeRegex) : null;
    return names.filter((n) => (!inc || inc.test(n)) && (!exc || !exc.test(n)));
  };

  const dedupe = (arr) => [...new Set((arr || []).filter(Boolean))];

  const md = groupSpec.mihomoDefaults || {
    url: 'http://www.gstatic.com/generate_204',
    interval: 300,
    timeout: 5000,
    expectedStatus: 204,
    lazy: true,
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
      console.log(`[build-mihomo] Skipping groupsOverride "${groupsOverrideFile}": ${err?.message || err}`);
    }
  }

  const resolveFixedMembers = (g, effectiveSurgeType, ov) => {
    if (effectiveSurgeType === 'smart') {
      return { before: [], after: [] };
    }
    const defaultFixed = Array.isArray(g.fixed) ? g.fixed : [];
    const defaultFixedAfter = Array.isArray(g.fixedAfter) ? g.fixedAfter : [];
    const defaultAll = dedupe([...defaultFixed, ...defaultFixedAfter]);
    const defaultDirect = defaultAll.includes('DIRECT');
    const defaultReject = defaultAll.includes('REJECT');
    const defaultSub = defaultAll.some((x) => x !== 'DIRECT' && x !== 'REJECT');

    const incDirect = typeof ov?.includeDirect === 'boolean' ? ov.includeDirect : defaultDirect;
    const incReject = typeof ov?.includeReject === 'boolean' ? ov.includeReject : defaultReject;
    const incSub = typeof ov?.includeSubGroups === 'boolean' ? ov.includeSubGroups : defaultSub;

    const keepItem = (item) => {
      if (item === 'DIRECT') return incDirect;
      if (item === 'REJECT') return incReject;
      return incSub;
    };
    const before = defaultFixed.filter(keepItem);
    const after = defaultFixedAfter.filter(keepItem);
    if (incDirect && !defaultAll.includes('DIRECT')) after.push('DIRECT');
    if (incReject && !defaultAll.includes('REJECT')) after.push('REJECT');
    return { before, after };
  };

  const proxyGroups = (groupSpec.groups || []).map((g) => {
    const ov = groupOverrides[g.name] || null;
    const defaultSurgeType = g.surgeType || (g.type === 'auto' ? 'smart' : 'select');
    const effectiveSurgeType =
      ov && VALID_SURGE_TYPES.has(ov.surgeType) ? ov.surgeType : defaultSurgeType;
    const isSmart = effectiveSurgeType === 'smart';
    const effectiveMihomoType = effectiveSurgeType === 'smart' ? 'url-test' : effectiveSurgeType;

    const defaultMode = g.includeRegex
      ? 'custom'
      : g.type === 'auto' || g.includeAll
        ? 'all'
        : 'fixed-only';
    let effectiveMode =
      ov && ['all', 'custom', 'fixed-only'].includes(ov.mode) ? ov.mode : defaultMode;
    if (isSmart && effectiveMode === 'fixed-only') {
      effectiveMode = 'all';
    }

    const { before, after } = resolveFixedMembers(g, effectiveSurgeType, ov);

    let nodes = [];
    if (effectiveMode === 'all') {
      nodes = allProxyNames;
    } else if (effectiveMode === 'custom') {
      if (ov && ov.mode === 'custom') {
        const picked = (Array.isArray(ov.clashNodes) ? ov.clashNodes : []).filter((n) =>
          allProxyNames.includes(n),
        );
        nodes = isSmart && picked.length === 0 ? allProxyNames : picked;
      } else if (g.includeRegex) {
        const matched = filterNames(allProxyNames, g.includeRegex, g.excludeRegex);
        nodes = matched.length > 0 ? matched : allProxyNames;
      } else {
        nodes = allProxyNames;
      }
    }

    const members = isSmart ? nodes : dedupe([...before, ...nodes, ...after]);
    const finalProxies = members.length > 0 ? members : ['DIRECT'];

    if (effectiveMihomoType === 'select') {
      return {
        name: g.name,
        type: 'select',
        proxies: finalProxies,
      };
    }

    return {
      name: g.name,
      type: effectiveMihomoType,
      proxies: finalProxies,
      url: md.url,
      interval: md.interval,
      timeout: md.timeout,
      'expected-status': md.expectedStatus,
      lazy: md.lazy,
    };
  });

  const finalConfig = {
    ...base,
    proxies,
    'proxy-groups': proxyGroups,
    'rule-providers': routing['rule-providers'] || {},
    rules: routing.rules || [],
  };

  return {
    ...input,
    $content: yaml.safeDump(finalConfig, { lineWidth: -1, noRefs: true }),
  };
}
