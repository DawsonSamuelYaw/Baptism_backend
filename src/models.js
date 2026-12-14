import mongoose from 'mongoose';

const { Schema, model } = mongoose;

// send "id" to the frontend and never leak internal fields
const toJSON = {
  virtuals: true,
  versionKey: false,
  transform: (doc, ret) => {
    delete ret._id;
    delete ret.password;
    delete ret.tokenVersion;
    delete ret.failedLogins;
    delete ret.lockedUntil;
  },
};

const timestamps = { createdAt: 'created_at', updatedAt: 'updated_at' };

const userSchema = new Schema(
  {
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    full_name: { type: String, required: true, trim: true },
    password: { type: String, required: true },
    role: { type: String, enum: ['admin', 'recorder'], default: 'recorder' },
    approved: { type: Boolean, default: false },
    tokenVersion: { type: Number, default: 0 },
    failedLogins: { type: Number, default: 0 },
    lockedUntil: Date,
  },
  { timestamps, toJSON }
);

const recordSchema = new Schema(
  {
    record_number: { type: String, required: true, unique: true },
    full_name: { type: String, required: true },
    date_of_birth: { type: String, required: true },
    date_of_baptism: { type: String, required: true },
    minister: { type: String, required: true },
    telephone: { type: String, required: true },
    assembly: String,
    notes: String,
    created_by: { type: Schema.Types.ObjectId, ref: 'User' },
    created_by_name: String,
    updated_by_name: String,
    deleted_at: { type: Date, default: null },
    deleted_by_name: String,
  },
  { timestamps, toJSON }
);

const ministerSchema = new Schema({ name: { type: String, unique: true, required: true } }, { toJSON });

const auditSchema = new Schema(
  {
    record_id: String,
    record_number: String,
    action: String,
    details: Object,
    acted_by_name: String,
    acted_at: { type: Date, default: Date.now },
  },
  { toJSON }
);

const counterSchema = new Schema({ _id: Number, last: { type: Number, default: 0 } });

export const User = model('User', userSchema);
export const BaptismRecord = model('BaptismRecord', recordSchema);
export const Minister = model('Minister', ministerSchema);
export const Audit = model('Audit', auditSchema);
export const Counter = model('Counter', counterSchema);
