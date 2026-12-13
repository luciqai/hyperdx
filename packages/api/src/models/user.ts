import {
  ONBOARDING_TASK_IDS,
  type OnboardingData,
  type OrgApiKeySurface,
  OrgApiKeySurfaceSchema,
} from '@hyperdx/common-utils/dist/types';
// @ts-expect-error don't install the @types for this package, as it conflicts with mongoose
import passportLocalMongoose from '@hyperdx/passport-local-mongoose';
import mongoose, { Schema } from 'mongoose';
import { v4 as uuidv4 } from 'uuid';

type ObjectId = mongoose.Types.ObjectId;

export interface IUser {
  _id: ObjectId;
  accessKey: string;
  createdAt: Date;
  email: string;
  googleId?: string;
  name: string;
  // Optional for docs predating this field; the `me` route defaults it.
  onboardingData?: OnboardingData;
  // A service account: no sign-in, not listed as a team member.
  isVirtual: boolean;
  // Set only on virtual users backing an org API key, whose accessKey holds the
  // key's SHA-256. createdBy is what marks a virtual user as one.
  expiresAt?: Date | null;
  lastUsedAt?: Date | null;
  revokedAt?: Date | null;
  createdBy?: ObjectId;
  // Only meaningful on an org-key virtual user (isVirtual with createdBy);
  // requireOrgKeySurface ignores it everywhere else. Absent means every
  // surface; a list means only those surfaces.
  allowedSurfaces?: OrgApiKeySurface[];
  team: ObjectId;
  role?: ObjectId;
}

export type UserDocument = mongoose.HydratedDocument<IUser>;

const UserSchema = new Schema(
  {
    name: String,
    email: {
      type: String,
      required: true,
    },
    googleId: {
      type: String,
      required: false,
    },
    team: { type: mongoose.Schema.Types.ObjectId, ref: 'Team' },
    role: { type: mongoose.Schema.Types.ObjectId, ref: 'Role' },
    accessKey: {
      type: String,
      default: function genUUID() {
        return uuidv4();
      },
    },
    isVirtual: {
      type: Boolean,
      default: false,
    },
    expiresAt: Date,
    lastUsedAt: Date,
    revokedAt: Date,
    createdBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    // Org API keys only; see requireOrgKeySurface. Mongoose defaults array
    // paths to [], which would read as "no surfaces", so default: undefined
    // keeps an unrestricted key indistinguishable from one created before this
    // field existed.
    allowedSurfaces: {
      type: [{ type: String, enum: OrgApiKeySurfaceSchema.options }],
      default: undefined,
    },
    onboardingData: {
      type: new Schema<OnboardingData>(
        {
          completedTasks: {
            type: [String],
            enum: ONBOARDING_TASK_IDS,
            default: [],
          },
          isDismissed: { type: Boolean, default: false },
        },
        { _id: false },
      ),
      default: () => ({ completedTasks: [], isDismissed: false }),
    },
  },
  {
    timestamps: true,
  },
);

// Depends on passport-local-mongoose's default `saltField` ('salt') and on
// callers `.select('+salt')`-ing it, since the plugin marks the field
// `select: false`. If the plugin config or a query's projection changes,
// `this.salt` silently becomes `undefined` and this virtual goes stale-false.
UserSchema.virtual('hasPasswordAuth').get(function (this: { salt?: string }) {
  return this.salt != null;
});

UserSchema.plugin(passportLocalMongoose, {
  usernameField: 'email',
  usernameLowerCase: true,
  usernameCaseInsensitive: true,
});

UserSchema.index({ email: 1 }, { unique: true });
UserSchema.index({ accessKey: 1 }, { unique: true });
UserSchema.index({ googleId: 1 }, { unique: true, sparse: true });

export default mongoose.model<IUser>('User', UserSchema);
