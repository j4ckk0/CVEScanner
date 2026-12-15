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

import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.Toolkit;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;
import java.awt.event.KeyEvent;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JComponent;
import javax.swing.JFrame;
import javax.swing.JMenu;
import javax.swing.JMenuBar;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSeparator;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.KeyStroke;
import javax.swing.SwingUtilities;
import org.jtools.cvescanner.cli.Options;
import org.jtools.cvescanner.cvss.Environment;
import org.jtools.cvescanner.engine.Engine;
import org.jtools.cvescanner.engine.ScanOptions;
import org.jtools.cvescanner.i18n.I18n;
import org.jtools.cvescanner.i18n.I18nLanguage;
import org.jtools.cvescanner.i18n.Phrase;
import org.jtools.cvescanner.ignore.IgnoredFinding;
import org.jtools.cvescanner.ignore.Ignores;
import org.jtools.cvescanner.model.Ecosystem;
import org.jtools.cvescanner.model.Finding;
import org.jtools.cvescanner.model.PackageSummary;
import org.jtools.cvescanner.model.ScanResult;
import org.jtools.cvescanner.model.Scoring;

/**
 * The window: the folder and the databases to scan, the ignore file and VEX documents to read, the environment to
 * score for, the tabs of findings and dependencies with their filters, the details of the finding selected. It lays its
 * parts out and runs the scan; each part is its own class (the toolbar's rows, the filters, the summary, the tables, the
 * Dependencies tab, the details, the status line, the menus, the tables' actions). Every text is bound to its key
 * (I18nLabels) and set again when the language changes.
 */
final class MainWindow extends JFrame {

    private final Options opts;
    private final Settings settings;
    private final I18nLabels labels = new I18nLabels();
    private final FindingsTable findings = new FindingsTable(labels);
    private final FindingTables tables = new FindingTables(labels);
    private final I18nLanguageBox languageBox = new I18nLanguageBox(labels);
    private final JTabbedPane tabs = new JTabbedPane();
    /** The tabs, in their order. */
    static final int FINDINGS_TAB = 0, DEPENDENCIES_TAB = 1, UNRESOLVED_TAB = 2, IGNORED_TAB = 3;
    private final DependencyTreeTab dependencyTab = new DependencyTreeTab(this::showSelected);

    private final DatabaseChoice databases;
    private final Toolbar toolbar;
    private final EnvironmentBar environmentBar;
    private final FixActions fixActions;
    private final IgnoreActions ignoreActions;
    /** An analysis carried from another computer: exported, opened, re-checked. */
    private final AnalysisActions analysisActions;
    private final VexDocuments vexDocuments;
    private final FilterBar filterBar;
    private final SummaryBar summaryBar;
    private final DetailsPane details;
    private final StatusLine status;
    private final ScanRun scanRun;
    private final ViewMenu viewMenu;
    private final RecentFolders recentFolders;
    private WelcomePanel welcome;
    /** Before the first scan the welcome, then the tables and the details. */
    private final JPanel centreCards = new JPanel(new CardLayout());
    /** The search, the filters and the counters: shown from the first scan, the welcome in their place before. */
    private final List<JComponent> afterScan = new ArrayList<>();
    /** The environment's row and the line below it: shown with the other settings, on the welcome too. */
    private final List<JComponent> environment = new ArrayList<>();
    /** The findings' table above, the details below. */
    private JSplitPane centre;
    /** The findings rows the table shows when the first scan's findings appear; the details have the rest. */
    static final int ROWS_SHOWN = 8;
    private boolean expert;

    private ScanResult result;
    /** The scan's findings scored for the environment, those the ignore file sets aside apart. */
    private Ignores.Split split = Ignores.Split.none(List.of());
    private boolean busy;   // progress messages arriving after a scan has finished are ignored

    MainWindow(Options opts, Settings settings) {
        this.opts = opts;
        this.settings = settings;
        setDefaultCloseOperation(EXIT_ON_CLOSE);
        setIconImages(AppIcon.images());   // the taskbar's and the title bar's, its dialogs' too
        nameForTests();
        labels.on(this::updateTitle);
        updateTitle();
        status = new StatusLine(labels);
        scanRun = new ScanRun(this, status, new ScanRun.Host() {
            public boolean busy() { return busy; }
            public void busy(boolean on) { setBusy(on); }
            public void show(ScanResult r) { showResult(r); }
        });
        databases = new DatabaseChoice(this, labels, settings, opts.dbFiles, opts.dbDir);
        recentFolders = new RecentFolders(labels, settings, this::open);
        ignoreActions = new IgnoreActions(this, labels, new IgnoreActions.Host() {
            public ScanResult result() { return result; }
            public Ignores.Split split() { return split; }
            public void reread(List<Phrase> warnings) {
                refreshFindings();
                updateStatusTipAfterReread(warnings);
            }
            public void say(Supplier<String> message) { status.say(message); }
            public Ignores carried() { return analysisActions.carried(); }
        }, opts.ignoreChoice(), this::targetFolder);
        vexDocuments = new VexDocuments(this, labels, settings, opts.vexFiles, this::targetFolder);
        fixActions = new FixActions(this, labels, findings, new FixActions.Host() {
            public ScanResult result() { return result; }
            public List<Finding> reported() { return split.active(); }
            public void say(Supplier<String> message) { status.say(message); }
            public void rescan() { startScan(); }
            public void busy(boolean on) { setBusy(on); }
            public boolean scanning() { return busy; }
        });
        analysisActions = new AnalysisActions(this, labels, new AnalysisActions.Host() {
            public ScanResult result() { return result; }
            public boolean busy() { return busy; }
            public List<Path> databases() { return databases.files(); }
            public ScanOptions options() { return scanOptions(); }
            public void say(Supplier<String> message) { status.say(message); }
            public Path reportsFolder() { return opts.outDir; }
            public Ignores ignores() { return ignoreActions.ignores(); }
            public Environment environment() { return environmentBar.environment(); }
            public boolean preferV4() { return environmentBar.preferV4(); }
        }, scanRun);
        toolbar = new Toolbar(this, labels, settings, opts, new Toolbar.Host() {
            public void scan() { startScan(); }
            public void export() { MainWindow.this.export(); }
            public void collapsedChanged() { showBlocks(); }
            public void fieldChanged() { updateReady(); }
        }, recentFolders, databases, ignoreActions, vexDocuments, fixActions.button());
        environmentBar = new EnvironmentBar(this, labels, settings, opts, () -> {
            updateSeverityHeader();
            rescore();
        });
        filterBar = new FilterBar(labels, opts.cveOnly, this::applyFilters);
        filterBar.onClear(findings.headerFilters::clear);
        findings.onHeaderFilter = this::applyFilters;
        summaryBar = new SummaryBar(labels, filterBar::minSeverity, filterBar::minSeverityIndex);
        details = new DetailsPane(findings, tables, labels, new DetailsPane.Host() {
            public boolean scanned() { return result != null; }
            public Ignores.Split split() { return split; }
            public Ignores ignores() { return ignoreActions.ignores(); }
            public Environment environment() { return environmentBar.environment(); }
            public void copyLink(String url) { MainWindow.this.copyLink(url); }
            public void ignore(Finding f) { MainWindow.this.ignore(f); }
            public void stopIgnoring(IgnoredFinding i) { ignoreActions.stopIgnoring(i); }
        });
        viewMenu = new ViewMenu(this, labels, settings, startsExpert(opts, settings), this::setExpert, this::showSeverityColors);
        setJMenuBar(menuBar());

        var north = new JPanel();
        north.setLayout(new BoxLayout(north, BoxLayout.Y_AXIS));
        // the rows of controls, each group apart: where to scan, how to score, what to show
        north.add(toolbar.panel());
        north.add(separator());
        environment.addAll(List.of(environmentBar.panel(), separator()));
        environment.forEach(north::add);
        afterScan.addAll(List.of(filterBar.panel(), summaryBar.panel()));
        afterScan.forEach(north::add);
        add(north, BorderLayout.NORTH);
        addComponentListener(new ComponentAdapter() {       // let wrapped toolbar rows re-flow when the window is resized
            @Override public void componentResized(ComponentEvent e) { north.revalidate(); }
        });

        TableActions.wire(findings, tables, labels, new TableActions.Host() {
            public void showSelected() { MainWindow.this.showSelected(); }
            public void copyLink(String url) { MainWindow.this.copyLink(url); }
            public void search(String text) { filterBar.search(text); }
            public void ignore(Finding f) { MainWindow.this.ignore(f); }
            public void stopIgnoring(IgnoredFinding i) { ignoreActions.stopIgnoring(i); }
        });
        tabs.addTab("", new JScrollPane(findings.table));
        tabs.addTab("", dependencyTab.component());
        tabs.addTab("", new JScrollPane(tables.unresolvedTable));
        tabs.addTab("", new JScrollPane(tables.ignoredTable));
        tabs.addChangeListener(_ -> showSelected());
        tabs.setPreferredSize(new Dimension(400, 420));
        centre = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tabs, details.component());
        centre.setResizeWeight(0);   // the window made taller or shorter: the details, the table keeping its rows
        centre.setDividerSize(10);
        centre.setBorder(BorderFactory.createEmptyBorder(0, 16, 0, 16));
        welcome = new WelcomePanel(labels, this::startScan);
        centreCards.add(welcome.component(), "welcome");
        centreCards.add(centre, "results");
        add(centreCards, BorderLayout.CENTER);
        // a folder dropped on the window, or on the welcome, is scanned
        var drop = new FolderDrop(this::open);
        setTransferHandler(drop);
        welcome.component().setTransferHandler(drop);
        add(status.panel(), BorderLayout.SOUTH);

        int menuKey = Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx();
        getRootPane().registerKeyboardAction(_ -> filterBar.focusSearch(), KeyStroke.getKeyStroke(KeyEvent.VK_F, menuKey),
                JComponent.WHEN_IN_FOCUSED_WINDOW);
        getRootPane().setDefaultButton(toolbar.scanButton());

        // what is shown from data rather than bound to one key: said again in the language chosen
        labels.on(this::updateChips);
        showSeverityColors();
        labels.on(this::updateCounts);
        labels.on(this::showSelected);
        labels.on(this::updateSeverityHeader);
        labels.on(() -> List.of(findings.table, dependencyTab.tree(), tables.unresolvedTable,
                tables.ignoredTable).forEach(JComponent::repaint));
        setSize(1480, 940);
        setMinimumSize(new Dimension(1000, 640));
        setLocationRelativeTo(null);
        applyMode(viewMenu.expert());
        databases.onChange(this::updateReady);
        labels.on(this::updateReady);
        if (opts.fromAnalysis != null) SwingUtilities.invokeLater(() -> analysisActions.open(opts.fromAnalysis));
        else if (opts.dirGiven) SwingUtilities.invokeLater(this::startScan);
    }

    // ------------------------------------------------------------------------------------ standard, expert
    /** Expert mode when the command line names what only it shows (an ignore file, VEX documents, a CVSS version), else as kept. */
    private static boolean startsExpert(Options opts, Settings settings) {
        return opts.ignoreFile != null || opts.noIgnore || !opts.vexFiles.isEmpty() || opts.cvssGiven
                || Boolean.parseBoolean(settings.get(Settings.EXPERT, "false"));
    }

    /** Standard mode hides the ignore file, the VEX documents and the CVSS version, and uses their defaults. */
    private void applyMode(boolean expert) {
        this.expert = expert;
        ignoreActions.standard(!expert);
        vexDocuments.standard(!expert);
        environmentBar.standard(!expert);
        showBlocks();
    }

    /**
     * What the window shows of its controls: the toolbar's rows as the mode and the collapse give them, the environment
     * with the other settings; the search, the filters and the counters from the first scan.
     */
    private void showBlocks() {
        boolean scanned = result != null;
        toolbar.show(scanned, expert);
        boolean hidden = toolbar.settingsHidden(scanned);
        environment.forEach(c -> c.setVisible(!hidden));
        afterScan.forEach(c -> c.setVisible(scanned));
        getContentPane().revalidate();
        getContentPane().repaint();
    }

    /** The divider set for the findings' table to show ROWS_SHOWN rows, the details below having the rest. */
    private void showRows() {
        var viewport = (javax.swing.JViewport) findings.table.getParent();
        int delta = ROWS_SHOWN * findings.table.getRowHeight() - viewport.getExtentSize().height;
        centre.setDividerLocation(Math.max(0, centre.getDividerLocation() + delta));
    }

    /** View ▸ Mode: the findings shown as the mode's settings give them, scanned again when the files read change. */
    private void setExpert(boolean expert) {
        Path ignore = ignoreActions.choice();
        List<Path> vex = vexDocuments.files();
        boolean v4 = environmentBar.preferV4();
        applyMode(expert);
        if (result == null || busy) return;
        boolean filesChanged = !Objects.equals(ignore, ignoreActions.choice()) || !vex.equals(vexDocuments.files());
        // an analysis from another computer and no database to re-check it against: shown as it is, not re-checked
        boolean canScan = !(toolbar.target() instanceof Target.Analysis && databases.files().isEmpty());
        if (filesChanged && canScan) startScan();
        else if (v4 != environmentBar.preferV4()) rescore();
    }

    /** The components the window test (WindowDriver) looks up, by a name no language changes. */
    private void nameForTests() {
        tabs.setName("tabs");
        languageBox.setName("language");
    }

    /** Where the ignore file's and the VEX documents' choosers open (Target.folder): they are made before the toolbar. */
    private Path targetFolder() {
        return toolbar.target().folder();
    }

    /** Scan, in the toolbar and in the welcome, only once there is a folder to analyze and a database to read. */
    private void updateReady() {
        welcome.ready(toolbar.updateReady(busy));
    }

    /** The window's title, with the analysis file shown when it is one carried from another computer. */
    private void updateTitle() {
        String title = I18n.text("window.title");
        if (result != null && result.imported() != null) title += " — " + Path.of(result.imported().file()).getFileName();
        setTitle(title);
    }

    /**
     * A path picked among the recent ones or dropped on the window, put in the folder field: a folder scanned, an
     * analysis file opened as it was scanned.
     */
    private void open(Path path) {
        if (busy) return;
        toolbar.setTarget(path);
        if (toolbar.target() instanceof Target.Analysis a) analysisActions.open(a.file());
        else startScan();
    }

    // ------------------------------------------------------------------------------------ menus, language
    private JMenuBar menuBar() {
        JMenu file = labels.menu(new JMenu(), "menu.file");
        JMenuItem export = labels.menu(new JMenuItem(), "menu.file.export");
        export.addActionListener(_ -> export());
        JMenuItem exit = labels.menu(new JMenuItem(), "menu.file.exit");
        exit.addActionListener(_ -> dispose());
        file.add(export);
        file.addSeparator();
        file.add(analysisActions.exportItem());
        file.add(analysisActions.openItem());
        file.addSeparator();
        file.add(exit);
        JMenuBar bar = new JMenuBar();
        bar.add(file);
        bar.add(viewMenu.menu());
        bar.add(HelpMenu.of(this, labels, settings));
        // the language on the right of the menus
        bar.add(Box.createHorizontalGlue());
        languageBox.onChoice(this::useLanguage);
        bar.add(languageBox);
        bar.add(Box.createHorizontalStrut(4));
        return bar;
    }

    /** Speaks this language from now on, and the next time (Settings). */
    private void useLanguage(I18nLanguage chosen) {
        I18n.use(chosen);
        settings.set(Settings.LANGUAGE, chosen.code());
        useSwingLocale();
        labels.relabel();
        languageBox.show(chosen);
        // a combo box keeps the width its texts had: measured again in the new language, as after a change of look
        SwingUtilities.updateComponentTreeUI(this);
        showSeverityColors();
    }

    /** Swing's own dialogs (the file chooser's buttons, a message's OK) in the language in use. */
    static void useSwingLocale() {
        Locale.setDefault(I18n.language().locale());
        JComponent.setDefaultLocale(I18n.language().locale());
    }

    // ------------------------------------------------------------------------------------ layout
    /** A line between two groups of controls, with room around it. */
    private static JComponent separator() {
        var line = new JPanel(new BorderLayout());
        line.setBorder(BorderFactory.createEmptyBorder(2, 16, 2, 16));
        line.add(new JSeparator(), BorderLayout.CENTER);
        line.setMaximumSize(new Dimension(Integer.MAX_VALUE, 8));
        return line;
    }

    /** The severity column says it is the environmental severity when an environment applies. */
    private void updateSeverityHeader() {
        var header = findings.table.getColumnModel().getColumn(findings.table.convertColumnIndexToView(FindingGroups.SEVERITY));
        header.setHeaderValue(I18n.text(environmentBar.environment().active() ? "column.envSeverity" : "column.severity"));
        findings.table.getTableHeader().repaint();
    }

    /** Recomputes every finding's scores for the current environment (no rescan needed). */
    private void rescore() {
        if (result == null) return;
        refreshFindings();   // the row selected kept, a finding or a package version (FindingsTable.filter)
        showSelected();
    }

    // ----------------------------------------------------------------------------------- filtering
    /** The filters applied to every table, then the counts; the first row selected when none is. */
    private void applyFilters() {
        findings.filter(filterBar.facets(), filterBar.searchTerms());
        tables.filter(filterBar.searchTerms(), filterBar.ecosystem());
        dependencyTab.filter(filterBar.ecosystem(), filterBar.searchTerms(), filterBar.facets().hideTransitive());
        summaryBar.active();
        updateCounts();
        if (findings.selectedRow() < 0) findings.selectRow(0);
        if (findings.selectedFinding() == null) details.show((Finding) null);
    }

    /** The tabs' titles and the line saying how many findings are shown. */
    private void updateCounts() {
        int shown = findings.shownFindings().size(), total = findings.allFindings().size();
        tabs.setTitleAt(FINDINGS_TAB, shown == total ? I18n.text("tab.findings", total) : I18n.text("tab.findings.filtered", shown, total));
        tabs.setTitleAt(DEPENDENCIES_TAB, dependencyTab.title());
        tabs.setTitleAt(UNRESOLVED_TAB, I18n.text("tab.unresolved", tables.unresolvedTable.getRowCount()));
        tabs.setTitleAt(IGNORED_TAB, I18n.text("tab.ignored", tables.ignoredTable.getRowCount()));
        int packages = findings.shownPackages();
        summaryBar.showing(result == null ? " " : shown == total ? I18n.text("showing.all", total, packages)
                : I18n.text("showing.some", shown, total, packages));
    }

    /** The severities' colours, those of the look in use, in the chips and the details. */
    private void showSeverityColors() {
        summaryBar.colours();
        showSelected();
    }

    private void updateChips() {
        summaryBar.count(findings.allFindings());
    }

    private void showSelected() {
        if (tabs.getSelectedIndex() == DEPENDENCIES_TAB) details.show(dependencyTab.selectedWorstFinding());
        else details.show(tabs.getSelectedIndex());
    }

    // --------------------------------------------------------------------------------- scanning
    /** Scan: the folder in the field scanned, or the analysis file in it re-checked. */
    private void startScan() {
        switch (toolbar.target()) {
            case Target.Analysis a -> analysisActions.recheck(a.file());
            case Target.Folder f when Files.isDirectory(f.path()) -> scan(f.path());
            case Target.Folder f -> notAFolder(f.path().toString());
            case Target.Invalid i -> notAFolder(i.text());
        }
    }

    private void notAFolder(String shown) {
        JOptionPane.showMessageDialog(this, SwingText.plain(I18n.text("scan.notAFolder", shown)), I18n.text("scan.notAFolder.title"),
                JOptionPane.WARNING_MESSAGE);
    }

    private void scan(Path dir) {
        recentFolders.scanned(dir);
        settings.set(Settings.LAST_FOLDER, dir.toAbsolutePath().normalize().toString());
        var dbFiles = databases.files();
        var options = scanOptions();
        scanRun.start(progress -> Engine.scan(dir, dbFiles, options, progress), "scan.failed.title");
    }

    /** What a scan reads, as the toolbar sets it: the Maven and Gradle caches the command line names, else the home folder's; none direct-only. */
    private ScanOptions scanOptions() {
        boolean direct = toolbar.directOnly();
        return new ScanOptions(ignoreActions.choice(), toolbar.scanMode(), viewMenu.dbMaxAge(), LocalDate.now(), vexDocuments.filesForScan(),
                direct ? null : opts.mavenRepositoryFound(), direct ? null : opts.gradleCacheFound(), opts.cacheDir(), direct);
    }

    private void setBusy(boolean busy) {
        this.busy = busy;
        updateReady();
        toolbar.exportEnabled(!busy && result != null);
        status.busy(busy);
        setCursor(busy ? Cursor.getPredefinedCursor(Cursor.WAIT_CURSOR) : Cursor.getDefaultCursor());
        fixActions.update();
        analysisActions.update();
    }

    private void showResult(ScanResult r) {
        var from = r.imported();
        if (from != null) recentFolders.scanned(Path.of(from.file()));
        // opened as it was scanned: scored as it was there; a re-check keeps the scoring chosen here
        if (from != null && !from.rechecked() && from.environment() != null) environmentBar.use(from.environment(), from.preferV4());
        result = r;
        updateTitle();
        analysisActions.update();
        boolean first = !centre.isShowing();
        ((CardLayout) centreCards.getLayout()).show(centreCards, "results");
        showBlocks();
        if (first) SwingUtilities.invokeLater(this::showRows);   // once laid out
        ignoreActions.scanned(r.ignores());
        findings.table.clearSelection();
        tables.ignoredTable.clearSelection();
        tables.unresolvedModel.setRows(r.unresolved());
        refreshFindings();
        toolbar.exportEnabled(true);
        // a tick stays only on a package version this scan still reports: another folder's mean nothing here
        var reported = PackageSummary.of(split.active()).stream().map(FindingsTable.PackageKey::of).collect(Collectors.toSet());
        findings.ticked.retainAll(reported);
        fixActions.update();
        int files = r.fileCounts().values().stream().mapToInt(Integer::intValue).sum();
        status.say(() -> {
            String scanned = I18n.text("scan.done", files, r.dependencies().size(), r.findings().size());
            if (from != null)   // carried from another computer: which file, when it was exported, whether matched again here
                scanned = I18n.text(from.rechecked() ? "scan.done.rechecked" : "scan.done.imported", Path.of(from.file()).getFileName(),
                        from.exportedAt() == null ? "?" : ScanResult.TIMESTAMP_UTC.format(from.exportedAt())) + "  ·  " + scanned;
            if (!r.snapshots().isEmpty()) scanned += "  ·  " + I18n.text("scan.done.databases", String.join(", ", r.snapshots().keySet()));
            int warnings = r.warnings().size() + split.warnings().size();
            if (warnings > 0) scanned += "  ·  " + I18n.text("scan.done.warnings", warnings);
            // an old database said where it is seen: its findings lack the vulnerabilities published since
            Long oldest = r.facts().oldestDatabaseDays();
            if (oldest != null) scanned += "  ·  " + I18n.text("scan.done.dbOld", oldest);
            // an ecosystem no database chosen covers: its dependencies unchecked, which no finding would say
            if (!r.facts().uncovered().isEmpty())
                scanned += "  ·  " + I18n.text("scan.done.noDatabaseFor", String.join(", ", r.facts().uncovered().stream().map(Ecosystem::id).toList()));
            return scanned;
        });
        updateStatusTip(r.warnings());
        if (files == 0)
            JOptionPane.showMessageDialog(this, I18n.text("scan.nothing"), I18n.text("scan.nothing.title"),
                    JOptionPane.INFORMATION_MESSAGE);
    }

    /** Whether a scan's findings are shown. */
    boolean scanned() {
        return result != null;
    }

    // ------------------------------------------------------------------------------- ignore file
    /** The findings scored for the environment, then set apart by the ignore file: the tables, the tree, the chips, the counts. */
    private void refreshFindings() {
        if (result == null) return;
        split = ignoreActions.ignores().split(Scoring.applyAll(result.findings(), environmentBar.environment(), environmentBar.preferV4()), LocalDate.now());
        findings.setFindings(split.active());
        tables.ignoredModel.setRows(split.ignored());
        dependencyTab.show(result.dependencies(), split.active());
        updateChips();
        applyFilters();
    }

    /** The status tooltip after the ignore file is read again: the scan's warnings, the file's own read anew. */
    private void updateStatusTipAfterReread(List<Phrase> reread) {
        var warnings = new ArrayList<Phrase>();
        if (result != null) {
            warnings.addAll(result.warnings());
            result.facts().ignoreFileWarnings().forEach(warnings::remove);   // the file read again says its own
        }
        warnings.addAll(reread);
        updateStatusTip(warnings);
    }

    /** The status line's tooltip: the databases read, the scan's warnings, the ignore file's. */
    private void updateStatusTip(List<Phrase> warnings) {
        var tip = new ArrayList<String>();
        if (result != null) result.snapshots().forEach((k, v) -> tip.add("<b>" + SwingText.html(k) + "</b>: " + SwingText.html(v.text())));
        warnings.forEach(w -> tip.add(SwingText.html(I18n.text("status.warning", w))));
        split.warnings().forEach(w -> tip.add(SwingText.html(I18n.text("status.warning", w))));
        status.tip(tip);
    }

    /** Ignore… on a finding; once the entry is written, the row now in its place is selected. */
    private void ignore(Finding f) {
        int row = findings.selectedRow();
        if (!ignoreActions.ignore(f)) return;
        findings.selectRow(row);
    }

    // ----------------------------------------------------------------------------- export, misc
    private void export() {
        ExportAction.run(this, opts.outDir, result, split, findings, environmentBar, status);
    }

    /** A link is copied, never opened: the program starts no browser (README, "No network"). */
    private void copyLink(String url) {
        if (url == null || url.isBlank()) return;
        Clipboard.copy(url);
        status.say(() -> I18n.text("link.copied", url));
    }
}
