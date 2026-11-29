/**
 * Sub-Store Script Operator: Assemble unified Clash/Mihomo profile from:
 *   $files[0]: config/mihomo-base.yaml
 *   $files[1]: config/groups.json
 *   $files[2]: generated/mihomo-routing.yaml
 *
 * Arguments (via script URL hash):
 *   collection - Sub-Store collection name holding Clash/Mihomo nodes (default: Clash-Nodes)
 */
async function operator(input, targetPlatform, context) {
  const args = typeof $arguments !== 'undefined' && $arguments ? $arguments : {};
  const collectionName = args.collection || 'Clash-Nodes';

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

  const proxyGroups = (groupSpec.groups || []).map((g) => {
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
