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
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutionException;
import javax.swing.JButton;
import javax.swing.JOptionPane;
import javax.swing.SwingWorker;
import org.jtools.cvescanner.fix.FixOutcome;
import org.jtools.cvescanner.fix.FixPlan;
import org.jtools.cvescanner.fix.FixPlanner;
import org.jtools.cvescanner.fix.FixRequest;
import org.jtools.cvescanner.fix.Machine;
import org.jtools.cvescanner.fix.ToolRunner;
import org.jtools.cvescanner.i18n.I18n;
import org.jtools.cvescanner.model.PackageSummary;
import org.jtools.cvescanner.model.ScanResult;

/**
 * Apply fixes: the package versions ticked in the findings' table upgraded by each project's own build tool, offline. The
 * plans are made in the background and shown (FixDialog); those confirmed run one after another (ToolRunner); then
 * what they gave is shown and the folder scanned again.
 */
final class FixActions {

    /** A step longer than this is stopped, its files put back: an offline tool that waits is waiting for the network. */
    private static final Duration STEP_TIMEOUT = Duration.ofMinutes(5);

    private final Component owner;
    private final FindingsTable findings;
    private final WindowState state;
    private final StatusLine status;
    /** The folder scanned again once fixes are applied. */
    private final Runnable rescan;
    private final JButton button = new JButton();
    private boolean running;

    FixActions(Component owner, I18nLabels labels, FindingsTable findings, WindowState state, StatusLine status, Runnable rescan) {
        this.owner = owner;
        this.findings = findings;
        this.state = state;
        this.status = status;
        this.rescan = rescan;
        button.setName("applyFixes");
        button.addActionListener(_ -> apply());
        findings.onTicked = this::update;
        labels.on(this::update);
    }

    JButton button() {
        return button;
    }

    /** The button says how many package versions are ticked; it acts once a scan is shown and nothing runs. */
    void update() {
        int n = findings.ticked.size();
        button.setText(I18n.text("toolbar.applyFixes", n));
        // an analysis made on another computer: its projects are there, not here
        boolean imported = state.result() != null && state.result().imported() != null;
        button.setEnabled(n > 0 && state.result() != null && !imported && !running && !state.busy());
        button.setToolTipText(imported ? I18n.text("toolbar.applyFixes.imported") : null);
    }

    private void apply() {
        ScanResult result = state.result();
        if (result == null || running || state.busy()) return;
        var reported = state.split().active();
        var requests = new ArrayList<FixRequest>();
        for (PackageSummary p : PackageSummary.of(reported))   // all the findings, whatever the filters show
            if (findings.ticked.contains(FindingsTable.PackageKey.of(p))) requests.add(FixRequest.of(p, reported, result.root()));
        if (requests.isEmpty()) return;
        setRunning(true);
        status.say(() -> I18n.text("fixDialog.checking", requests.size()));
        new SwingWorker<List<FixPlan>, Void>() {
            @Override
            protected List<FixPlan> doInBackground() {
                return new FixPlanner(result.root(), Machine.current()).plan(requests);
            }

            @Override
            protected void done() {
                List<FixPlan> plans;
                try {
                    plans = get();
                } catch (InterruptedException | ExecutionException e) {
                    failed(e);
                    return;
                }
                state.busy(false);   // the checks are done: no progress shown while the user chooses
                status.say(() -> I18n.text("fixDialog.checked", plans.size()));
                var chosen = FixDialog.confirm(owner, plans, result.root());
                if (chosen.isEmpty()) {
                    setRunning(false);
                    status.say(() -> I18n.text("fixDialog.cancelled"));
                    return;
                }
                runFixes(chosen);
            }
        }.execute();
    }

    private void runFixes(List<FixPlan> plans) {
        state.busy(true);
        new SwingWorker<List<FixOutcome>, String>() {
            @Override
            protected List<FixOutcome> doInBackground() {
                var runner = new ToolRunner(STEP_TIMEOUT);
                var outcomes = new ArrayList<FixOutcome>();
                for (FixPlan plan : plans) {
                    var r = plan.request();
                    outcomes.add(runner.run(plan, step -> publish(I18n.text("fixDialog.running", r.pkg(), r.to(), step))));
                }
                return outcomes;
            }

            @Override
            protected void process(List<String> steps) {
                String last = steps.getLast();
                status.say(() -> last);
            }

            @Override
            protected void done() {
                List<FixOutcome> outcomes;
                try {
                    outcomes = get();
                } catch (InterruptedException | ExecutionException e) {
                    failed(e);
                    return;
                }
                for (FixOutcome o : outcomes)
                    if (o.applied()) {
                        var r = o.plan().request();
                        findings.ticked.remove(new FindingsTable.PackageKey(r.ecosystem(), r.pkg(), r.from()));
                    }
                setRunning(false);
                long applied = outcomes.stream().filter(FixOutcome::applied).count();
                status.say(() -> I18n.text("fixDialog.results.count", applied, outcomes.size() - applied));
                FixDialog.results(owner, outcomes);
                rescan.run();
            }
        }.execute();
    }

    private void setRunning(boolean running) {
        this.running = running;
        state.busy(running);
        update();
    }

    private void failed(Exception e) {
        setRunning(false);
        Throwable cause = e instanceof ExecutionException && e.getCause() != null ? e.getCause() : e;
        JOptionPane.showMessageDialog(owner, SwingText.plain(String.valueOf(cause.getMessage())), I18n.text("fixDialog.title"),
                JOptionPane.ERROR_MESSAGE);
    }
}
