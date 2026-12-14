import { Router } from 'express';
import mongoose from 'mongoose';
import { User, BaptismRecord, Minister, Audit, Counter } from './models.js';
import { requireAuth, requireAdmin } from './auth.js';

const router = Router();
router.use(requireAuth);

router.param('id', (req, res, next, id) => {
  if (!mongoose.isValidObjectId(id)) return res.status(404).json({ message: 'Not found.' });
  next();
});

const nameOf = (user) => user.full_name || user.email;

const log = (req, action, record, details) =>
  Audit.create({
    record_id: record?.id,
    record_number: record?.record_number,
    action,
    details,
    acted_by_name: nameOf(req.user),
  });

const isDate = (s) =>
  /^\d{4}-\d{2}-\d{2}$/.test(s) && !isNaN(new Date(s)) && new Date(s).toISOString().startsWith(s);

// turn the request body into clean strings, or return an error message
function readRecord(body) {
  const text = (key, max) => String(body[key] || '').trim().slice(0, max);
  const data = {
    full_name: text('full_name', 120),
    date_of_birth: text('date_of_birth', 10),
    date_of_baptism: text('date_of_baptism', 10),
    minister: text('minister', 100),
    telephone: text('telephone', 20).replace(/[\s-]/g, '').replace(/^0/, '+233'),
    assembly: text('assembly', 120),
    notes: text('notes', 1000),
  };
  if (!data.full_name || !data.minister) return { error: 'Name and minister are required.' };
  if (!isDate(data.date_of_birth) || !isDate(data.date_of_baptism)) return { error: 'Invalid date.' };
  if (data.date_of_baptism < data.date_of_birth) {
    return { error: 'Baptism date cannot be before date of birth.' };
  }
  if (!/^\+233[2-9]\d{8}$/.test(data.telephone)) return { error: 'Invalid Ghana phone number.' };
  return { data };
}

// ---------- records ----------
router.get('/records', async (req, res) => {
  res.json(await BaptismRecord.find({ deleted_at: null }).sort({ created_at: -1 }));
});

router.get('/records/deleted', requireAdmin, async (req, res) => {
  res.json(await BaptismRecord.find({ deleted_at: { $ne: null } }).sort({ deleted_at: -1 }));
});

router.get('/records/:id', async (req, res) => {
  const record = await BaptismRecord.findOne({ _id: req.params.id, deleted_at: null });
  if (!record) return res.status(404).json({ message: 'Record not found.' });
  const audit = await Audit.find({ record_id: record.id }).sort({ acted_at: -1 });
  res.json({ record, audit });
});

router.post('/records', async (req, res) => {
  const { data, error } = readRecord(req.body);
  if (error) return res.status(400).json({ message: error });

  // warn about possible duplicates unless the user confirms
  if (req.body.confirm_duplicate !== true) {
    const same = await BaptismRecord.findOne({
      deleted_at: null,
      date_of_birth: data.date_of_birth,
      full_name: data.full_name,
    }).collation({ locale: 'en', strength: 2 });
    if (same) {
      return res.status(409).json({
        duplicate: true,
        message: `${same.full_name} already has record ${same.record_number}.`,
      });
    }
  }

  const year = Number(data.date_of_baptism.slice(0, 4));
  const counter = await Counter.findByIdAndUpdate(
    year,
    { $inc: { last: 1 } },
    { new: true, upsert: true }
  );
  const record = await BaptismRecord.create({
    ...data,
    record_number: `TNT-${year}-${String(counter.last).padStart(4, '0')}`,
    created_by: req.user._id,
    created_by_name: nameOf(req.user),
  });
  await log(req, 'created', record);
  res.status(201).json(record);
});

router.put('/records/:id', async (req, res) => {
  const { data, error } = readRecord(req.body);
  if (error) return res.status(400).json({ message: error });
  const record = await BaptismRecord.findOne({ _id: req.params.id, deleted_at: null });
  if (!record) return res.status(404).json({ message: 'Record not found.' });

  const changed = Object.keys(data).filter((key) => (record[key] || '') !== data[key]);
  record.set({ ...data, updated_by_name: nameOf(req.user) });
  await record.save();
  await log(req, 'updated', record, { fields: changed });
  res.json(record);
});

// records go to the recycle bin instead of being lost forever
router.delete('/records/:id', requireAdmin, async (req, res) => {
  const record = await BaptismRecord.findOneAndUpdate(
    { _id: req.params.id, deleted_at: null },
    { deleted_at: new Date(), deleted_by_name: nameOf(req.user) }
  );
  if (!record) return res.status(404).json({ message: 'Record not found.' });
  await log(req, 'deleted', record);
  res.json({ ok: true });
});

router.post('/records/:id/restore', requireAdmin, async (req, res) => {
  const record = await BaptismRecord.findByIdAndUpdate(req.params.id, { deleted_at: null });
  if (!record) return res.status(404).json({ message: 'Record not found.' });
  await log(req, 'restored', record);
  res.json({ ok: true });
});

// ---------- ministers ----------
router.get('/ministers', async (req, res) => {
  res.json(await Minister.find().sort({ name: 1 }));
});

router.post('/ministers', async (req, res) => {
  const name = String(req.body.name || '').trim().slice(0, 100);
  if (!name) return res.status(400).json({ message: 'Name is required.' });
  const minister = await Minister.findOneAndUpdate({ name }, { name }, { upsert: true, new: true });
  res.status(201).json(minister);
});

// ---------- admin ----------
router.get('/users', requireAdmin, async (req, res) => {
  res.json(await User.find().sort({ created_at: 1 }));
});

router.patch('/users/:id', requireAdmin, async (req, res) => {
  if (req.params.id === req.user.id) {
    return res.status(400).json({ message: 'You cannot change your own access.' });
  }
  const changes = {};
  if (['admin', 'recorder'].includes(req.body.role)) changes.role = req.body.role;
  if (typeof req.body.approved === 'boolean') changes.approved = req.body.approved;
  const user = await User.findByIdAndUpdate(req.params.id, changes, { new: true });
  if (!user) return res.status(404).json({ message: 'User not found.' });
  await log(req, 'user access changed', null, { user: user.email, ...changes });
  res.json(user);
});

router.get('/activity', requireAdmin, async (req, res) => {
  res.json(await Audit.find().sort({ acted_at: -1 }).limit(200));
});

export default router;
