package org.jtools.cvescanner;

/*-
 * #%L
 * CVEScanner
 * %%
 * Copyright (C) 2026 jtools.org
 * %%
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * 
 *      http://www.apache.org/licenses/LICENSE-2.0
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 * #L%
 */

import java.util.ArrayList;
import java.util.List;
import org.jtools.cvescanner.ignore.Ignores;
import org.jtools.cvescanner.model.ScanResult;

/**
 * What the window shows and is doing, which several of its parts read: the scan shown, its findings as the ignore
 * entries set them apart, whether a scan, an analysis or the fixes' checks run. The window sets the scan and its
 * findings; whoever runs something sets busy, and the window is told.
 */
final class WindowState {

    private ScanResult result;
    private Ignores.Split split = Ignores.Split.none(List.of());
    private boolean busy;
    private final List<Runnable> onBusy = new ArrayList<>();

    /** The scan shown; null before the first. */
    ScanResult result() {
        return result;
    }

    void result(ScanResult shown) {
        result = shown;
    }

    /** Whether a scan's findings are shown. */
    boolean scanned() {
        return result != null;
    }

    /** The scan's findings scored for the environment, those the ignore entries set aside apart. */
    Ignores.Split split() {
        return split;
    }

    void split(Ignores.Split split) {
        this.split = split;
    }

    /** Something runs: nothing else is started meanwhile, and progress arriving after it ends is dropped. */
    boolean busy() {
        return busy;
    }

    void busy(boolean on) {
        busy = on;
        onBusy.forEach(Runnable::run);
    }

    /** Told whenever busy is set. */
    void onBusy(Runnable listener) {
        onBusy.add(listener);
    }
}
