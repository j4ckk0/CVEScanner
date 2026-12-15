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

import java.awt.Component;
import java.util.List;
import java.util.concurrent.ExecutionException;
import javax.swing.JOptionPane;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import org.jtools.cvescanner.i18n.I18n;
import org.jtools.cvescanner.model.ScanListener;
import org.jtools.cvescanner.model.ScanResult;

/**
 * A scan, or an analysis opened or re-checked, run away from the event thread: the window busy meanwhile, its progress
 * on the status line, then its result shown, or its failure said.
 */
final class ScanRun {

    /** What the window gives: whether it is busy, being made busy, the result to show. */
    interface Host {
        boolean busy();

        void busy(boolean on);

        void show(ScanResult r);
    }

    /** What runs: given the listener that says its progress on the status line. */
    interface Work {
        ScanResult run(ScanListener progress) throws Exception;
    }

    private final Component owner;
    private final StatusLine status;
    private final Host host;

    ScanRun(Component owner, StatusLine status, Host host) {
        this.owner = owner;
        this.status = status;
        this.host = host;
    }

    /** Runs the work, unless the window is busy; on a failure, its message under this title. */
    void start(Work work, String failedTitleKey) {
        if (host.busy()) return;
        host.busy(true);
        ScanListener progress = listener();
        new SwingWorker<ScanResult, Void>() {
            @Override
            protected ScanResult doInBackground() throws Exception {
                return work.run(progress);
            }

            @Override
            protected void done() {
                host.busy(false);
                try {
                    host.show(get());
                } catch (ExecutionException e) {
                    status.say(() -> I18n.text("scan.failed"));
                    JOptionPane.showMessageDialog(owner, SwingText.plain(e.getCause().getMessage()), I18n.text(failedTitleKey),
                            JOptionPane.ERROR_MESSAGE);
                    status.tip(List.of());   // the tooltip goes with the status text, which now says the failure
                } catch (InterruptedException _) {
                    Thread.currentThread().interrupt();
                }
            }
        }.execute();
    }

    /** Progress said on the status line; what arrives once the run is over is dropped. */
    private ScanListener listener() {
        return new ScanListener() {
            public void status(String m) { SwingUtilities.invokeLater(() -> { if (host.busy()) status.say(() -> m); }); }
            public void progress(double f) { SwingUtilities.invokeLater(() -> { if (host.busy()) status.progress(f); }); }
        };
    }
}
