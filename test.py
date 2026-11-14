from pyigz import read_iga

title_archive = read_iga("Title.bld")

title_archive.extractAll("testout")