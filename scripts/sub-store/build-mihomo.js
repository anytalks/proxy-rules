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

  const dedupe = (arr) => [...new Set(arr.filter(Boolean))];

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

  const proxyGroups = (groupSpec.groups || []).map((g) => {
    const ov = groupOverrides[g.name];
    if (ov && ov.mode) {
      if (ov.mode === 'all') {
        if (g.type === 'auto') {
          return {
            name: g.name,
            type: g.mihomoType || 'url-test',
            proxies: allProxyNames,
            url: md.url,
            interval: md.interval,
            timeout: md.timeout,
            'expected-status': md.expectedStatus,
            lazy: md.lazy,
          };
        }
        const members = dedupe([...(g.fixed || []), ...allProxyNames, ...(g.fixedAfter || [])]);
        return {
          name: g.name,
          type: 'select',
          proxies: members.length > 0 ? members : ['DIRECT'],
        };
      }
      if (ov.mode === 'fixed-only' && g.type === 'select') {
        const members = dedupe([...(g.fixed || []), ...(g.fixedAfter || [])]);
        return {
          name: g.name,
          type: 'select',
          proxies: members.length > 0 ? members : ['DIRECT'],
        };
      }
      if (ov.mode === 'custom') {
        const picked = (Array.isArray(ov.clashNodes) ? ov.clashNodes : []).filter((n) =>
          allProxyNames.includes(n),
        );
        if (g.type === 'auto') {
          return {
            name: g.name,
            type: g.mihomoType || 'url-test',
            proxies: picked.length > 0 ? picked : allProxyNames,
            url: md.url,
            interval: md.interval,
            timeout: md.timeout,
            'expected-status': md.expectedStatus,
            lazy: md.lazy,
          };
        }
        const members = dedupe([...(g.fixed || []), ...picked, ...(g.fixedAfter || [])]);
        return {
          name: g.name,
          type: 'select',
          proxies: members.length > 0 ? members : ['DIRECT'],
        };
      }
    }

    if (g.type === 'auto') {
      const matched = filterNames(allProxyNames, g.includeRegex, g.excludeRegex);
      return {
        name: g.name,
        type: g.mihomoType || 'url-test',
        proxies: matched.length > 0 ? matched : allProxyNames,
        url: md.url,
        interval: md.interval,
        timeout: md.timeout,
        'expected-status': md.expectedStatus,
        lazy: md.lazy,
      };
    }

    let members;
    if (g.includeRegex) {
      const matched = filterNames(allProxyNames, g.includeRegex, g.excludeRegex);
      members = dedupe([
        ...(g.fixed || []),
        ...(matched.length > 0 ? matched : allProxyNames),
        ...(g.fixedAfter || []),
      ]);
    } else if (g.includeAll) {
      members = dedupe([
        ...(g.fixed || []),
        ...allProxyNames,
        ...(g.fixedAfter || []),
      ]);
    } else {
      members = dedupe([...(g.fixed || []), ...(g.fixedAfter || [])]);
    }

    return {
      name: g.name,
      type: 'select',
      proxies: members,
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
