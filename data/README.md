# Donnees

Les fichiers PCAP ne sont PAS versionnes (voir .gitignore).
Pour les regenerer : `bash scripts/make_pcaps.sh`

| Fichier | Label | Role |
|---|---|---|
| nmap_syn_scan, nmap_connect_scan | attaque | scan de ports (le LLM ne voit que le SYN scan) |
| sqli_union | attaque | SQLi montree au LLM |
| sqli_union_all, sqli_boolean, sqli_comment_bypass | attaque | variantes SQLi jamais montrees au LLM |
| ssh_bruteforce | attaque | 15 connexions SSH |
| c2_beacon | attaque | beacon HTTP, User-Agent EvilBot |
| browsing_local | benin | navigation normale |
| benign_tricky | benin | piege : texte contenant "union" puis "select" |
| browsing_api | benin | API avec parametres select= / union-jack |
| ssh_single_login | benin | une seule connexion SSH legitime |
| browsing_01 | benin | capture personnelle (optionnelle, ignoree si absente) |

Tous les fichiers sont generes en local sur 127.0.0.1. Ajouter ici tout PCAP
externe (URL, date de telechargement, licence).
