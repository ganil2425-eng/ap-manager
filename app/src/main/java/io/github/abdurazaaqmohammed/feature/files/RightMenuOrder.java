package io.github.abdurazaaqmohammed.feature.files;

import android.content.Context;
import android.content.SharedPreferences;
import androidx.preference.PreferenceManager;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import com.apmanager.app.R;

public final class RightMenuOrder {

    public static final String FILTER = "filter";
    public static final String SEARCH = "search";
    public static final String XML_SEARCH = "xml_search";
    public static final String SEARCH_RESULTS = "search_results";
    public static final String CLEAR_SEARCH = "clear_search";
    public static final String MINIMIZED_PROCESSES = "minimized_processes";
    public static final String TASKS = "tasks";
    public static final String SELECT_ALL = "select_all";
    public static final String SORT = "sort";
    public static final String SHOW_SYSTEM_HIDDEN = "show_system_hidden";
    public static final String SHOW_MANUAL_HIDDEN = "show_manual_hidden";
    public static final String SHOW_FOLDER_SIZE = "show_folder_size";
    public static final String ADD_BOOKMARK = "add_bookmark";
    public static final String SET_AS_HOME = "set_as_home";
    public static final String SWAP_PANES = "swap_panes";
    public static final String COMPARE_FOLDERS = "compare_folders";
    public static final String DUPLICATE_FINDER = "duplicate_finder";
    public static final String CLEAN_EMPTY = "clean_empty";
    public static final String BATCH_REPLACE = "batch_replace";
    public static final String REGEX_TESTER = "regex_tester";
    public static final String ARCHIVE_REPAIR_CHECKSUM = "archive_repair_checksum";
    public static final String OFFLINE_AI = "offline_ai";
    public static final String FEATURE_GUIDE = "feature_guide";
    public static final String THEME_TOGGLE = "theme_toggle";
    public static final String PREFERENCES = "preferences";
    public static final String EXIT = "exit";

    public static final String[] DEFAULT_ORDER = {
            FILTER,
            SEARCH,
            XML_SEARCH,
            SEARCH_RESULTS,
            CLEAR_SEARCH,
            MINIMIZED_PROCESSES,
            TASKS,
            SELECT_ALL,
            SORT,
            COMPARE_FOLDERS,
            DUPLICATE_FINDER,
            CLEAN_EMPTY,
            BATCH_REPLACE,
            REGEX_TESTER,
            ARCHIVE_REPAIR_CHECKSUM,
            OFFLINE_AI,
            FEATURE_GUIDE,
            THEME_TOGGLE,
            SHOW_SYSTEM_HIDDEN,
            SHOW_MANUAL_HIDDEN,
            SHOW_FOLDER_SIZE,
            ADD_BOOKMARK,
            SET_AS_HOME,
            SWAP_PANES,
            PREFERENCES,
            EXIT
    };

    public record MenuItem(String id, String label) {}

    private RightMenuOrder() {}

    public static List<String> load(Context context) {
        List<String> order = new ArrayList<>();
        try {
            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
            String saved = prefs.getString("right_menu_order", "");
            if (saved != null && !saved.isEmpty()) {
                for (String id : saved.split(",")) {
                    id = id.trim();
                    if (!id.isEmpty() && !order.contains(id)) order.add(id);
                }
            }
        } catch (Exception ignored) {}

        for (String id : DEFAULT_ORDER) {
            if (!order.contains(id)) order.add(id);
        }
        return order;
    }

    public static void save(Context context, List<String> order) {
        if (order == null) return;
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < order.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append(order.get(i));
        }
        PreferenceManager.getDefaultSharedPreferences(context).edit()
                .putString("right_menu_order", sb.toString()).apply();
    }

    public static Set<String> getHiddenIds(Context context) {
        try {
            Set<String> set = PreferenceManager.getDefaultSharedPreferences(context)
                    .getStringSet("right_menu_hidden_ids", null);
            if (set != null) return new HashSet<>(set);
        } catch (Exception ignored) {}
        return new HashSet<>();
    }

    public static void setHiddenIds(Context context, Set<String> hiddenIds) {
        try {
            PreferenceManager.getDefaultSharedPreferences(context).edit()
                    .putStringSet("right_menu_hidden_ids", hiddenIds == null ? new HashSet<>() : hiddenIds)
                    .apply();
        } catch (Exception ignored) {}
    }

    public static String labelFor(Context context, String id) {
        if (id == null) return "";
        switch (id) {
            case FILTER: return context.getString(R.string.filter);
            case SEARCH: return context.getString(R.string.search);
            case XML_SEARCH: return context.getString(R.string.xml_search);
            case SEARCH_RESULTS: return context.getString(R.string.search_results);
            case CLEAR_SEARCH: return context.getString(R.string.clear_search_results);
            case MINIMIZED_PROCESSES: return context.getString(R.string.minimized_processes);
            case TASKS: return context.getString(R.string.tasks);
            case SELECT_ALL: return context.getString(R.string.menu_select_all);
            case SORT: return context.getString(R.string.sort);
            case SHOW_SYSTEM_HIDDEN: return context.getString(R.string.menu_show_system_hidden);
            case SHOW_MANUAL_HIDDEN: return context.getString(R.string.menu_show_manual_hidden);
            case SHOW_FOLDER_SIZE: return context.getString(R.string.show_folder_size);
            case ADD_BOOKMARK: return context.getString(R.string.menu_add_bookmark);
            case SET_AS_HOME: return context.getString(R.string.set_as_home);
            case SWAP_PANES: return context.getString(R.string.menu_swap_panes);
            case COMPARE_FOLDERS: return context.getString(R.string.compare_folders);
            case DUPLICATE_FINDER: return context.getString(R.string.duplicate_finder);
            case CLEAN_EMPTY: return context.getString(R.string.clean_empty_folders);
            case BATCH_REPLACE: return context.getString(R.string.batch_find_replace);
            case REGEX_TESTER: return context.getString(R.string.regex_tester_title);
            case ARCHIVE_REPAIR_CHECKSUM: return context.getString(R.string.integrity_repair_tools);
            case OFFLINE_AI: return "Offline AI Studio";
            case FEATURE_GUIDE: return "Feature Guide & Flow Chart";
            case THEME_TOGGLE: return "Switch Dark / Day Theme";
            case PREFERENCES: return context.getString(R.string.preferences);
            case EXIT: return context.getString(R.string.exit);
            default: return id;
        }
    }

    public static int iconFor(String id) {
        if (id == null) return R.drawable.baseline_info_24;
        switch (id) {
            case FILTER: return R.drawable.baseline_filter_list_24;
            case SEARCH:
            case XML_SEARCH: return R.drawable.baseline_search_24;
            case SEARCH_RESULTS: return R.drawable.ic_eye_mt;
            case CLEAR_SEARCH: return R.drawable.close_24px;
            case MINIMIZED_PROCESSES: return R.drawable.ic_arrow_up_mt;
            case TASKS: return R.drawable.baseline_task_24;
            case SELECT_ALL: return R.drawable.baseline_select_all_24;
            case SORT: return R.drawable.baseline_sort_24;
            case COMPARE_FOLDERS: return R.drawable.baseline_compare_24;
            case DUPLICATE_FINDER: return R.drawable.control_point_duplicate_24px;
            case CLEAN_EMPTY: return R.drawable.baseline_delete_24;
            case BATCH_REPLACE: return R.drawable.baseline_search_24;
            case REGEX_TESTER: return R.drawable.code_24px;
            case ARCHIVE_REPAIR_CHECKSUM: return R.drawable.ic_shield_24;
            case OFFLINE_AI: return R.drawable.code_24px;
            case FEATURE_GUIDE: return R.drawable.baseline_info_24;
            case THEME_TOGGLE: return R.drawable.dark;
            case SHOW_SYSTEM_HIDDEN:
            case SHOW_MANUAL_HIDDEN: return R.drawable.visibility_off_24px;
            case SHOW_FOLDER_SIZE: return R.drawable.folder_24px;
            case ADD_BOOKMARK: return R.drawable.baseline_bookmark_24;
            case SET_AS_HOME: return R.drawable.baseline_home_24;
            case SWAP_PANES: return R.drawable.baseline_swap_horiz_24;
            case PREFERENCES: return R.drawable.baseline_settings_24;
            case EXIT: return R.drawable.baseline_exit_to_app_24;
            default: return R.drawable.baseline_info_24;
        }
    }

    /** MT-Pro category badge accent color for each right-menu tool. */
    public static int colorFor(String id) {
        if (id == null) return 0xFF42A5F5;
        switch (id) {
            case OFFLINE_AI:
            case FEATURE_GUIDE:
            case REGEX_TESTER:
                return 0xFF26C6DA; // Cyan: AI, Flow, Regex
            case FILTER:
            case SEARCH:
            case XML_SEARCH:
            case SEARCH_RESULTS:
            case SORT:
            case COMPARE_FOLDERS:
                return 0xFF42A5F5; // Blue: Search, Sort, Compare
            case CLEAN_EMPTY:
            case CLEAR_SEARCH:
            case ARCHIVE_REPAIR_CHECKSUM:
            case DUPLICATE_FINDER:
                return 0xFFEF5350; // Coral Red: Clean, Repair, Deduplicate
            case BATCH_REPLACE:
            case TASKS:
            case MINIMIZED_PROCESSES:
                return 0xFFAB47BC; // Purple: Batch, Background Tasks
            case SHOW_FOLDER_SIZE:
            case ADD_BOOKMARK:
            case SET_AS_HOME:
                return 0xFFFFA726; // Amber: Folders, Bookmarks, Home
            case THEME_TOGGLE:
            case PREFERENCES:
            case SWAP_PANES:
            case SELECT_ALL:
            case SHOW_SYSTEM_HIDDEN:
            case SHOW_MANUAL_HIDDEN:
            default:
                return 0xFF26A69A; // Teal: Workspace, Theme, Preferences
        }
    }
}
