"""Offline DEX analysis. References and call paths are not execution evidence."""
import sys
from collections import defaultdict, deque
from androguard.misc import AnalyzeAPK
from loguru import logger
logger.remove()
RULES = {'Camera': ('Landroid/hardware/Camera;', 'Landroid/hardware/camera2/'), 'Microphone': ('Landroid/media/AudioRecord;', 'Landroid/media/MediaRecorder;'), 'Network': ('Ljava/net/', 'Lokhttp3/'), 'Dynamic loading': ('Ldalvik/system/DexClassLoader;', 'Ldalvik/system/InMemoryDexClassLoader;'), 'Reflection': ('Ljava/lang/reflect/',), 'Command execution': ('Ljava/lang/Runtime;->exec', 'Ljava/lang/ProcessBuilder;->start'), 'Accessibility': ('Landroid/accessibilityservice/',)}
a, dex, analysis = AnalyzeAPK(sys.argv[1])
print('DEX files:', len(dex))
print('Declared permissions:', ', '.join(a.get_permissions()))
labels = defaultdict(set)
reverse = defaultdict(set)
counts = defaultdict(int)
for method in analysis.get_methods():
    if method.is_external():
        continue
    caller = str(method.get_method())
    for _, target, _ in method.get_xref_to():
        callee = str(target.get_method())
        reverse[callee].add(caller)
        for name, patterns in RULES.items():
            if any(p in callee for p in patterns):
                labels[caller].add(name)
                counts[name] += 1
                if counts[name] <= 5:
                    print(f'API reference {name}: {caller} -> {callee}')
for name in RULES:
    print(f'{name}: {counts[name]} call references')
# Bounded reverse reachability: common caller, not proof of data flow.
def ancestors(seeds):
    seen = set(seeds)
    queue = deque((x, 0) for x in seeds)
    while queue and len(seen) < 20000:
        node, depth = queue.popleft()
        if depth >= 6:
            continue
        for parent in reverse[node]:
            if parent not in seen:
                seen.add(parent)
                queue.append((parent, depth + 1))
    return seen
network = ancestors([m for m, tags in labels.items() if 'Network' in tags])
for sensor in ('Camera', 'Microphone'):
    common = network & ancestors([m for m, tags in labels.items() if sensor in tags])
    if common:
        print(f'REVIEW: {sensor} and network share {len(common)} bounded call-graph ancestors; data transfer not established')
        for m in sorted(common)[:5]:
            print('Common caller:', m)
for name in ('Dynamic loading', 'Command execution'):
    if counts[name]:
        print(f'REVIEW: {name}; legitimate uses possible')
print('Bounded static call graph only; no taint flow or runtime execution established.')
