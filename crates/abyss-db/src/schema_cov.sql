-- Coverage: what a run of a `cov` variant executed. Added with schema version 2; a
-- report written before that gets these tables the first time it is opened for writing.
--
-- Lines are the ones the compiler generated code for: a line with count 0 has code that
-- the run never reached, a line that is not here has none.

CREATE TABLE cov_line(
    run_id  INTEGER NOT NULL REFERENCES run(id) ON DELETE CASCADE,
    file_id INTEGER NOT NULL REFERENCES file(id),
    line    INTEGER NOT NULL,
    count   INTEGER NOT NULL,             -- how often the line ran
    PRIMARY KEY(run_id, file_id, line)
) WITHOUT ROWID;

CREATE TABLE cov_function(
    run_id   INTEGER NOT NULL REFERENCES run(id) ON DELETE CASCADE,
    file_id  INTEGER NOT NULL REFERENCES file(id),
    line     INTEGER NOT NULL,            -- first line of the function
    end_line INTEGER NOT NULL,            -- last one
    name     TEXT NOT NULL,               -- as the compiler names it
    count    INTEGER NOT NULL,            -- how often it was entered
    PRIMARY KEY(run_id, file_id, line, name)
) WITHOUT ROWID;
CREATE INDEX cov_function_name ON cov_function(name);

-- The two (or more) ways out of each condition. `side` counts them within the line.
CREATE TABLE cov_branch(
    run_id  INTEGER NOT NULL REFERENCES run(id) ON DELETE CASCADE,
    file_id INTEGER NOT NULL REFERENCES file(id),
    line    INTEGER NOT NULL,
    side    INTEGER NOT NULL,
    count   INTEGER NOT NULL,             -- how often this way was taken
    PRIMARY KEY(run_id, file_id, line, side)
) WITHOUT ROWID;
