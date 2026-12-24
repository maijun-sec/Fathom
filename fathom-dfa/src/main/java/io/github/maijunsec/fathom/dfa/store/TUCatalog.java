/*
 * Copyright (c) 2026 maijun
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
package io.github.maijunsec.fathom.dfa.store;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * In-memory index from {@link GlobalFunctionId} to the
 * {@link TUCatalogEntry} that contains it.
 */
public final class TUCatalog {

    private final Map<GlobalFunctionId, TUCatalogEntry> functionToTU = new LinkedHashMap<>();

    public TUCatalog() {}

    public GlobalFunctionId register(TUCatalogEntry entry, GlobalFunctionId id) {
        functionToTU.put(id, entry);
        return id;
    }

    public Optional<TUCatalogEntry> lookup(GlobalFunctionId id) {
        return Optional.ofNullable(functionToTU.get(id));
    }

    public boolean contains(GlobalFunctionId id) {
        return functionToTU.containsKey(id);
    }

    public Set<GlobalFunctionId> allFunctions() {
        return Collections.unmodifiableSet(functionToTU.keySet());
    }

    public Collection<TUCatalogEntry> allEntries() {
        return Collections.unmodifiableCollection(functionToTU.values());
    }

    public List<TUCatalogEntry> distinctEntries() {
        return functionToTU.values().stream().distinct().collect(Collectors.toList());
    }

    public List<GlobalFunctionId> siblingsOf(GlobalFunctionId id) {
        TUCatalogEntry e = functionToTU.get(id);
        if (e == null) return List.of();
        List<GlobalFunctionId> out = new ArrayList<>();
        for (Map.Entry<GlobalFunctionId, TUCatalogEntry> en : functionToTU.entrySet()) {
            if (en.getValue() == e) out.add(en.getKey());
        }
        return out;
    }
}
