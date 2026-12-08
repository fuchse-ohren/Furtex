//! SecLists loading, folder-only extraction and list catalogue.

use crate::types::Fingerprint;
use std::collections::HashSet;
use std::path::Path;

pub struct ListDef {
    pub id: &'static str,
    pub path: &'static str,
    pub starter: &'static str,
}

pub const LISTS: &[ListDef] = &[
    ListDef {
        id: "quickhits",
        path: "Discovery/Web-Content/quickhits.txt",
        starter: "admin\nadministrator\nlogin\nlogon\nsignin\ndashboard\napi\nv1\nv2\nbackup\nbackups\nuploads\nupload\nimages\nimg\nassets\nstatic\nfiles\ndocs\ndocumentation\nhelp\nsupport\nstatus\nhealth\nmetrics\ndebug\ntest\ntests\ndev\ndevelopment\nstaging\nstage\nprod\nprivate\nsecret\ninternal\ncgi-bin\nscripts\njs\ncss\nfonts\nrobots.txt.bak\n",
    },
    ListDef {
        id: "common",
        path: "Discovery/Web-Content/common.txt",
        starter: "admin\nadmin_area\nadministration\nadministrator\nadminpanel\napi\napp\napps\narchive\nassets\nauth\nauthenticate\nbackup\nbackups\nbin\nblog\nboard\ncache\ncgi-bin\ncgi\nchat\ncheckout\nclient\nclients\ncms\ncode\nconfig\nconfiguration\nconsole\ncontact\ncontent\ncss\ndashboard\ndata\ndatabase\ndb\ndebug\ndemo\ndesktop\ndev\ndevops\ndocs\ndocumentation\ndownload\ndownloads\nebay\nedit\nemail\nemployee\nengine\nentry\nexample\nexport\next\nfaq\nfeed\nfiles\nfolder\nfonts\nforum\nform\nforms\ngallery\ngames\nglobal\nhelp\nhome\nhost\nimages\nimg\ninclude\nincludes\nindex\ninfo\ninstall\ninternal\nintranet\ninvoice\njs\njson\nkey\nkeys\nlang\nlanguage\nlatest\nlib\nlibs\nlink\nlinks\nlist\nlog\nlogin\nlogout\nlogs\nmail\nmain\nmanage\nmanagement\nmanager\nmanual\nmap\nmedia\nmember\nmembers\nmem\nmenu\nmessaging\nmisc\nmobile\nmodule\nmodules\nmy\nnav\nnews\nnotes\noffice\nold\norder\norders\nout\noverview\npage\npages\npanel\npassword\npay\npayment\nphpinfo\nplugin\nplugins\nportal\nprivate\nprod\nproduction\nprofile\nproject\nprojects\npublic\nregister\nremote\nreport\nrepository\nreset\nresources\nroot\nrss\nsale\nsearch\nsecure\nsecurity\nserver\nservice\nservices\nsetup\nshare\nshop\nsignin\nsignup\nsite\nsites\nsource\nsql\nsrc\nstaff\nstaffs\nstatic\nstats\nstatus\nstorage\nstore\nsupport\nsys\nsystem\ntemp\ntest\ntesting\nthemes\nthumb\ntmp\ntools\ntrash\nupdate\nupdates\nupload\nuploads\nuser\nusers\nutil\nutils\nvar\nvendor\nversion\nversions\nvideo\nweb\nwebroot\nwebsite\nwebservice\nworkspace\nwp\nwp-admin\nwp-content\nwp-includes\n",
    },
    ListDef {
        id: "raft-small-directories",
        path: "Discovery/Web-Content/raft-small-directories.txt",
        starter: "admin\nadministration\napi\napp\narchive\nassets\nattachments\nbackup\nbackups\nbin\nblog\nboards\ncache\ncgi-bin\nchat\nclient\ncms\ncode\nconfig\nconsole\ncontent\ncount\ndashboard\ndata\ndb\ndebug\ndemo\ndesktop\ndev\ndocs\ndownload\ndownloads\ndump\nedit\nemail\nexample\nfiles\nfonts\nforum\ngallery\ngames\nhelp\nhome\nimages\nimg\ninclude\nincludes\ninstall\ninternal\nintranet\njs\njson\nkey\nlang\nlib\nlist\nlog\nlogin\nlogs\nmail\nmanager\nmap\nmedia\nmember\nmenu\nmisc\nmobile\nmodule\nmodules\nnews\nnotes\nold\norder\npages\npanel\npassword\npay\nplugins\nportal\nprivate\nprod\nprofile\nproject\npublic\nregister\nreport\nresources\nroot\nsearch\nsecure\nserver\nservice\nsetup\nshare\nshop\nsignin\nsignup\nsite\nsource\nsql\nsrc\nstatic\nstats\nstatus\nstorage\nstore\nsupport\nsystem\ntemp\ntest\nthemes\ntmp\ntools\ntrash\nupdate\nupload\nuploads\nuser\nusers\nutil\nvendor\nversion\nweb\nwp\nwp-admin\nwp-content\nwp-includes\ndatabase\ndatabases\ndevops\ndeployment\ndeploy\nreleases\nrelease\nbuild\nbuilds\narchive\narchives\nsrcs\nsnapshot\nsnapshots\nrepo\nrepos\ngit\nsvn\n.git\n.env\nsecrets\nprivate-keys\nkeys\ncerts\nssl\nbackup.zip\ntest.php\n",
    },
    ListDef {
        id: "wordpress",
        path: "Discovery/Web-Content/CMS/wordpress.fuzz.txt",
        starter: "wp-admin\nwp-content\nwp-includes\nwp-content/plugins\nwp-content/themes\nwp-content/uploads\nwp-json\nwp-json/wp/v2\nwp-login.php.bak\nwp-config\nwp-config.php.bak\nxmlrpc.php.bak\nreadme.html\nlicense.txt\nwp-links-opml.php\nwp-trackback.php\nwp-cron.php\nwp-signup.php\nwp-activate.php\nwp-comments-post.php\nwp-mail.php\nfeed\nrss\nfeed/rss2\nfeed/atom\ncomments\nsearch\ncategory\npage\ntag\nauthor\nwp-sitemap.xml\nsitemap.xml\nrobots.txt\nwp-admin/admin-ajax.php.bak\nwp-admin/install.php\nwp-admin/setup-config.php\nwp-admin/options.php\nwp-admin/users.php\nwp-admin/plugins.php\nwp-admin/themes.php\nwp-admin/upload.php\nwp-admin/images\nwp-admin/includes\nwp-admin/js\nwp-admin/css\nwp-includes/css\nwp-includes/js\nwp-includes/images\nwp-content/cache\nwp-content/gallery\nwp-content/languages\nwp-content/mu-plugins\nwp-content/upgrade\n",
    },
];

fn list_dir(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join("seclists")
}

fn file_for(data_dir: &Path, def: &ListDef) -> std::path::PathBuf {
    list_dir(data_dir).join(def.id).with_extension("txt")
}

/// Write starter lists where missing (full SecLists files can replace them).
pub fn ensure_lists(data_dir: &Path) {
    let dir = list_dir(data_dir);
    let _ = std::fs::create_dir_all(&dir);
    let license = dir.join("LICENSE");
    if !license.exists() {
        let _ = std::fs::write(
            &license,
            "SecLists (https://github.com/danielmiessler/SecLists/) is MIT licensed.\n\
             The starter wordlists shipped here are a small subset; replace the .txt files\n\
             with the upstream SecLists files for full coverage. Updates are manual.\n",
        );
    }
    for def in LISTS {
        let path = file_for(data_dir, def);
        if !path.exists() {
            let _ = std::fs::write(&path, def.starter);
        }
    }
}

/// Folder-only candidates: no query strings, no file extensions, no parameters.
pub fn extract_folders(text: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in text.lines() {
        let mut line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.contains('?') || line.contains('=') {
            continue;
        }
        line = line.trim_matches('/').trim();
        if line.is_empty() {
            continue;
        }
        if line.contains('.') || line.contains(' ') || line.contains(',') {
            continue;
        }
        if !line
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/'))
        {
            continue;
        }
        if seen.insert(line.to_string()) {
            out.push(line.to_string());
        }
    }
    out
}

pub fn load_folders(data_dir: &Path, id: &str) -> Vec<String> {
    let Some(def) = LISTS.iter().find(|l| l.id == id) else {
        return Vec::new();
    };
    let path = file_for(data_dir, def);
    match std::fs::read_to_string(&path) {
        Ok(text) => extract_folders(&text),
        Err(_) => extract_folders(def.starter),
    }
}

pub fn catalog(data_dir: &Path) -> String {
    LISTS
        .iter()
        .map(|l| {
            format!(
                "- {} ({}): {} — {} 件",
                l.id,
                l.path,
                l.id,
                load_folders(data_dir, l.id).len()
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Heuristic list choice when the LLM is unavailable.
pub fn heuristic_lists(fp: &Fingerprint) -> Vec<String> {
    let cms = fp.cms.to_ascii_lowercase();
    let server = fp.server.to_ascii_lowercase();
    if cms.contains("wordpress") || server.contains("wordpress") {
        vec!["quickhits".to_string(), "common".to_string(), "wordpress".to_string()]
    } else {
        vec!["quickhits".to_string(), "common".to_string()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_folders_survive() {
        let text = "admin/\nlogin.php\nsearch?q=1\nfoo=bar\n.a\nnested/dir/\n# comment\n\nadmin\nwp-admin\n";
        let folders = extract_folders(text);
        assert_eq!(folders, vec!["admin", "nested/dir", "wp-admin"]);
    }

    #[test]
    fn starters_are_usable() {
        for def in LISTS {
            let folders = extract_folders(def.starter);
            assert!(!folders.is_empty(), "{} has starter entries", def.id);
            assert!(
                folders.iter().all(|f| !f.contains('.')),
                "{} contains only folder names",
                def.id
            );
        }
    }

    #[test]
    fn heuristic_prefers_wordpress() {
        let fp = Fingerprint {
            cms: "wordpress".into(),
            ..Default::default()
        };
        assert!(heuristic_lists(&fp).contains(&"wordpress".to_string()));
        assert_eq!(
            heuristic_lists(&Fingerprint::default()),
            vec!["quickhits".to_string(), "common".to_string()]
        );
    }
}
