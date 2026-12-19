-- Keep the planner's graph projection durable. Every graph mutation advances
-- desired_watermark in the same transaction; a planner round conditionally
-- advances committed_watermark after it has consumed its snapshot.
-- This state deliberately lives on explorations, rather than a projection table:
-- the graph and its projection cursor share one lifecycle and outcome guards
-- forbid a new application table for derived state.
ALTER TABLE explorations ADD COLUMN IF NOT EXISTS projection_desired_watermark BIGINT NOT NULL DEFAULT 0 CHECK (projection_desired_watermark >= 0);
ALTER TABLE explorations ADD COLUMN IF NOT EXISTS projection_committed_watermark BIGINT NOT NULL DEFAULT 0 CHECK (projection_committed_watermark >= 0 AND projection_committed_watermark <= projection_desired_watermark);
ALTER TABLE explorations ADD COLUMN IF NOT EXISTS projection_state TEXT NOT NULL DEFAULT 'healthy' CHECK (projection_state IN ('healthy', 'degraded'));
ALTER TABLE explorations ADD COLUMN IF NOT EXISTS projection_reason TEXT NOT NULL DEFAULT '';

CREATE OR REPLACE FUNCTION mark_exploration_projection_dirty() RETURNS trigger AS $$
DECLARE
    graph_id BIGINT;
BEGIN
    IF TG_TABLE_NAME = 'exploration_anchors' THEN
        SELECT exploration_id INTO graph_id
        FROM exploration_nodes
        WHERE id = COALESCE(NEW.node_id, OLD.node_id);
    ELSIF TG_OP = 'DELETE' THEN
        graph_id := OLD.exploration_id;
    ELSE
        graph_id := NEW.exploration_id;
    END IF;

    IF graph_id IS NOT NULL THEN
        UPDATE explorations
        SET projection_desired_watermark = projection_desired_watermark + 1,
            updated_at = now()
        WHERE id = graph_id;
    END IF;

    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = 'exploration_nodes'::regclass AND tgname = 'trg_exploration_nodes_projection_dirty' AND NOT tgisinternal) THEN
        CREATE TRIGGER trg_exploration_nodes_projection_dirty
        AFTER INSERT OR UPDATE OR DELETE ON exploration_nodes
        FOR EACH ROW EXECUTE FUNCTION mark_exploration_projection_dirty();
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = 'exploration_edges'::regclass AND tgname = 'trg_exploration_edges_projection_dirty' AND NOT tgisinternal) THEN
        CREATE TRIGGER trg_exploration_edges_projection_dirty
        AFTER INSERT OR UPDATE OR DELETE ON exploration_edges
        FOR EACH ROW EXECUTE FUNCTION mark_exploration_projection_dirty();
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = 'exploration_anchors'::regclass AND tgname = 'trg_exploration_anchors_projection_dirty' AND NOT tgisinternal) THEN
        CREATE TRIGGER trg_exploration_anchors_projection_dirty
        AFTER INSERT OR DELETE ON exploration_anchors
        FOR EACH ROW EXECUTE FUNCTION mark_exploration_projection_dirty();
    END IF;
END;
$$;
